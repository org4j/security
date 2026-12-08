package io.github.org4j.security;

import io.github.org4j.valkey.ValkeyKeys;
import jakarta.servlet.http.HttpServletRequest;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import org.jspecify.annotations.Nullable;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.ssl.SslBundles;
import org.springframework.cache.Cache;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.env.Environment;
import org.springframework.http.HttpMethod;
import org.springframework.security.authentication.AuthenticationManagerResolver;
import org.springframework.security.authentication.ProviderManager;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.annotation.web.configurers.AuthorizeHttpRequestsConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationProvider;
import org.springframework.security.oauth2.server.resource.web.BearerTokenResolver;
import org.springframework.security.oauth2.server.resource.web.authentication.BearerTokenAuthenticationFilter;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.access.AccessDeniedHandler;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import org.springframework.security.web.util.matcher.OrRequestMatcher;
import org.springframework.security.web.util.matcher.RequestMatcher;

/**
 * The API's one security chain, in place of Boot's: stateless, routes from {@code org4j.security.*}
 * with anything not listed refused, tokens checked against Boot's issuer or the trusted issuers,
 * and 401 and 403 answered by the app's own handlers.
 */
@AutoConfiguration(
    afterName = SecurityConstants.VALKEY_AUTO_CONFIGURATION,
    beforeName = {
      SecurityConstants.BOOT_WEB_SECURITY,
      SecurityConstants.BOOT_MANAGEMENT_SECURITY,
      SecurityConstants.BOOT_RESOURCE_SERVER_SECURITY,
      SecurityConstants.BOOT_OAUTH2_CLIENT_SECURITY
    })
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
@EnableConfigurationProperties(SecurityProperties.class)
// A route admits roles; an operation may narrow them further with @PreAuthorize.
@EnableMethodSecurity
public class SecurityAutoConfiguration {

  @Bean
  @ConditionalOnMissingBean
  KeycloakJwtConverter keycloakJwtConverter() {
    return new KeycloakJwtConverter();
  }

  @Bean
  @ConditionalOnMissingBean
  BearerTokenResolver bearerTokenResolver(SecurityProperties properties) {
    // With DPoP required, a Bearer token is read on the bearer routes only: elsewhere such a
    // request
    // stays signed out.
    if (properties.dpop().required()) {
      RequestMatcher bearer = routes(properties.dpop().bearerRoutes());
      return new PublicRouteTokenResolver(request -> !bearer.matches(request));
    }
    ArrayList<String> withoutToken = new ArrayList<>(properties.publicRoutes());
    withoutToken.addAll(properties.dpop().proofRoutes());
    withoutToken.addAll(properties.clientCertificates().keySet());
    return new PublicRouteTokenResolver(routes(withoutToken));
  }

  @Bean
  @ConditionalOnMissingBean(SecurityFilterChain.class)
  SecurityFilterChain apiSecurity(
      HttpSecurity http,
      SecurityProperties properties,
      AuthenticationEntryPoint unauthenticated,
      AccessDeniedHandler denied,
      KeycloakJwtConverter converter,
      BearerTokenResolver tokens,
      Environment environment,
      ObjectProvider<SslBundles> bundles,
      ObjectProvider<JwtDecoder> decoders,
      @Qualifier(SecurityConstants.DPOP_REPLAYS_BEAN) ObjectProvider<Cache> replays) {
    // Spring Security applies the Customizer<HttpSecurity> beans first, and the first matching
    // rule wins: a module's own route rule would silently beat the configured ones.
    if (hasRouteRules(http)) {
      throw new IllegalStateException(SecurityConstants.ROUTES_IN_CONFIGURATION);
    }
    if (!properties.issuers().isEmpty()
        && environment.containsProperty(SecurityConstants.BOOT_ISSUER_URI)) {
      throw new IllegalStateException(SecurityConstants.ISSUERS_AND_ISSUER_URI);
    }
    // A bundle not defined stops startup here (NoSuchSslBundleException).
    AuthenticationManagerResolver<HttpServletRequest> trusted =
        properties.issuers().isEmpty()
            ? null
            : TrustedIssuers.resolver(
                properties.issuers(),
                converter,
                properties.sslBundle() == null
                    ? null
                    : bundles.getObject().getBundle(properties.sslBundle()));
    if (!properties.clientCertificates().isEmpty()) {
      http.addFilterBefore(
          new ClientCertificateFilter(properties.clientCertificates(), denied),
          BearerTokenAuthenticationFilter.class);
    }
    SecurityProperties.Dpop dpop = properties.dpop();
    AuthenticationEntryPoint signedOut =
        dpop.required() ? DpopProofs.challenged(unauthenticated) : unauthenticated;
    if (dpop.enabled()) {
      DpopProofs proofs = DpopProofs.create(dpop, replays.getIfAvailable());
      RequestMatcher proofRoutes = routes(dpop.proofRoutes());
      http.addFilterBefore(
              new DpopProofFilter(proofRoutes, proofs, unauthenticated),
              BearerTokenAuthenticationFilter.class)
          .addFilterBefore(
              proofs.tokenFilter(
                  trusted == null ? bootIssuer(decoders.getIfAvailable(), converter) : trusted,
                  proofRoutes,
                  unauthenticated),
              BearerTokenAuthenticationFilter.class);
    }
    return http.csrf(AbstractHttpConfigurer::disable)
        .sessionManagement(
            session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
        .authorizeHttpRequests(
            routes -> {
              properties
                  .publicRoutes()
                  .forEach(route -> routes.requestMatchers(route(route)).permitAll());
              // The proof filter has let only a request with a valid proof this far.
              dpop.proofRoutes().forEach(route -> routes.requestMatchers(route(route)).permitAll());
              // The certificate filter has let only the route's own client this far.
              properties
                  .clientCertificates()
                  .keySet()
                  .forEach(route -> routes.requestMatchers(route(route)).permitAll());
              properties
                  .signedInRoutes()
                  .forEach(route -> routes.requestMatchers(route(route)).authenticated());
              properties
                  .roles()
                  .forEach(
                      (route, role) ->
                          routes
                              .requestMatchers(route(route))
                              .hasAnyRole(role.toArray(String[]::new)));
              routes.anyRequest().denyAll();
            })
        .exceptionHandling(
            errors -> errors.authenticationEntryPoint(signedOut).accessDeniedHandler(denied))
        .oauth2ResourceServer(
            server -> {
              server
                  .bearerTokenResolver(tokens)
                  .authenticationEntryPoint(signedOut)
                  .accessDeniedHandler(denied);
              // Several trusted issuers, or Boot's one issuer-uri.
              if (trusted == null) {
                server.jwt(jwt -> jwt.jwtAuthenticationConverter(converter));
              } else {
                server.authenticationManagerResolver(trusted);
              }
            })
        .build();
  }

  private static AuthenticationManagerResolver<HttpServletRequest> bootIssuer(
      @Nullable JwtDecoder decoder, KeycloakJwtConverter converter) {
    if (decoder == null) {
      throw new IllegalStateException(SecurityConstants.DPOP_WITHOUT_DECODER);
    }
    JwtAuthenticationProvider provider = new JwtAuthenticationProvider(decoder);
    provider.setJwtAuthenticationConverter(converter);
    ProviderManager manager = new ProviderManager(provider);
    return request -> manager;
  }

  private static RequestMatcher routes(List<String> routes) {
    List<RequestMatcher> matchers = routes.stream().map(SecurityAutoConfiguration::route).toList();
    return matchers.isEmpty() ? request -> false : new OrRequestMatcher(matchers);
  }

  static RequestMatcher route(String route) {
    String[] parts = route.trim().split(SecurityConstants.METHOD_SEPARATOR, 2);
    PathPatternRequestMatcher.Builder paths = PathPatternRequestMatcher.withDefaults();
    return parts.length == 2
        ? paths.matcher(HttpMethod.valueOf(parts[0].toUpperCase(Locale.ROOT)), parts[1].trim())
        : paths.matcher(parts[0]);
  }

  /** The proofs already taken, kept in Valkey when the app has it. */
  @Configuration(proxyBeanMethods = false)
  @ConditionalOnClass(name = SecurityConstants.VALKEY_KEYS)
  static class DpopReplays {

    @Bean(SecurityConstants.DPOP_REPLAYS_BEAN)
    @ConditionalOnBean(ValkeyKeys.class)
    Cache org4jDpopReplays(ValkeyKeys valkey) {
      return new ReplayCache(valkey);
    }
  }

  // Spring Security looks a configurer up by its raw class; AuthorizeHttpRequestsConfigurer is
  // generic, and no class literal can name its type argument.
  @SuppressWarnings("unchecked")
  private static boolean hasRouteRules(HttpSecurity http) {
    return http.getConfigurer(AuthorizeHttpRequestsConfigurer.class) != null;
  }
}
