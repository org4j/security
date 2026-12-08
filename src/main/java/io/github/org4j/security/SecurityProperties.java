package io.github.org4j.security;

import java.net.URI;
import java.net.URISyntaxException;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import javax.security.auth.x500.X500Principal;
import org.jspecify.annotations.Nullable;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.ConstructorBinding;
import org.springframework.boot.context.properties.bind.DefaultValue;

/**
 * Who may call what. {@code public} routes need no token; {@code signed-in} routes need a valid
 * token and no particular role; {@code roles} maps a route to the realm role it needs, checked in
 * the order written. Any route not listed is refused. A route may start with an HTTP method: {@code
 * "POST /api/v1/registrations/**"}. {@code issuers} trusts tokens from several issuers, each with
 * the roles it may grant, instead of Boot's one {@code issuer-uri}.
 *
 * @param publicRoutes routes anyone may call, without a token
 * @param signedInRoutes routes any caller with a valid token may call, whatever its roles; the
 *     operation decides what it gives
 * @param roles each route and the realm roles that may call it (one, or several separated by
 *     commas: any of them), in order; a route not listed is refused
 * @param issuers trusted issuers, each with the audience its tokens must name and the roles it may
 *     grant; empty, Boot's one issuer-uri is used
 * @param sslBundle the SSL bundle ({@code spring.ssl.bundle.*}) whose trust store the issuers' keys
 *     are fetched with, for an issuer whose certificate comes from the app's own CA; unset, the
 *     JVM's trust store
 * @param dpop DPoP (RFC 9449): routes that take a key's proof instead of a token, and tokens bound
 *     to a key
 * @param clientCertificates routes kept for one client, each with its certificate's subject, such
 *     as {@code CN=keycloak}: no token is read there, and any other client is refused
 */
@ConfigurationProperties(SecurityConstants.PROPERTIES_PREFIX)
public record SecurityProperties(
    @DefaultValue List<String> publicRoutes,
    @DefaultValue List<String> signedInRoutes,
    @DefaultValue LinkedHashMap<String, List<String>> roles,
    @DefaultValue List<Issuer> issuers,
    @Nullable String sslBundle,
    @DefaultValue Dpop dpop,
    @DefaultValue LinkedHashMap<String, String> clientCertificates) {

  @ConstructorBinding
  public SecurityProperties {
    issuers.forEach(Issuer::check);
    if (sslBundle != null && issuers.isEmpty()) {
      throw new IllegalArgumentException(SecurityConstants.SSL_BUNDLE_WITHOUT_ISSUERS);
    }
    HashSet<String> uris = new HashSet<String>();
    for (SecurityProperties.Issuer issuer : issuers) {
      if (!uris.add(issuer.uri())) {
        throw new IllegalArgumentException(SecurityConstants.ISSUER_TWICE.formatted(issuer.uri()));
      }
    }
    clientCertificates.forEach(
        (route, subject) -> {
          try {
            new X500Principal(subject);
          } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException(
                SecurityConstants.CLIENT_SUBJECT_INVALID.formatted(route, subject), e);
          }
        });
    roles.forEach(
        (route, names) -> {
          if (names.isEmpty() || names.stream().anyMatch(String::isBlank)) {
            throw new IllegalArgumentException(SecurityConstants.ROLE_MISSING.formatted(route));
          }
        });
  }

  public SecurityProperties(
      List<String> publicRoutes,
      List<String> signedInRoutes,
      LinkedHashMap<String, List<String>> roles,
      List<Issuer> issuers,
      @Nullable String sslBundle) {
    this(
        publicRoutes,
        signedInRoutes,
        roles,
        issuers,
        sslBundle,
        new Dpop(List.of(), false, null, List.of()),
        new LinkedHashMap<>());
  }

  /**
   * DPoP (RFC 9449) with ES256 proofs, each taken once across every copy of the app.
   *
   * @param proofRoutes routes called before a token exists, such as sign-in: a valid proof is
   *     enough, and {@link CurrentUser#keyThumbprint()} names its key
   * @param required every access token must be bound to a key ({@code cnf.jkt}) and come as {@code
   *     Authorization: DPoP} with that key's proof; a {@code Bearer} token is refused
   * @param publicUrl the address clients call, such as {@code https://api.example.com}: a proof's
   *     {@code htu} must be it and the request's path, not the app's own address
   * @param bearerRoutes routes that take a {@code Bearer} token although DPoP is {@code required},
   *     such as staff routes called from a browser; needs {@code required}
   */
  public record Dpop(
      @DefaultValue List<String> proofRoutes,
      boolean required,
      @Nullable String publicUrl,
      @DefaultValue List<String> bearerRoutes) {

    public Dpop {
      if (publicUrl != null) {
        publicUrl = origin(publicUrl);
      }
      if ((!proofRoutes.isEmpty() || required) && publicUrl == null) {
        throw new IllegalArgumentException(SecurityConstants.DPOP_PUBLIC_URL_MISSING);
      }
      if (!bearerRoutes.isEmpty() && !required) {
        throw new IllegalArgumentException(SecurityConstants.DPOP_BEARER_ROUTES_WITHOUT_REQUIRED);
      }
    }

    public boolean enabled() {
      return !proofRoutes.isEmpty() || required;
    }

    private static String origin(String url) {
      String trimmed = url.endsWith("/") ? url.substring(0, url.length() - 1) : url;
      try {
        URI uri = new URI(trimmed);
        if (uri.isAbsolute()
            && uri.getHost() != null
            && uri.getRawPath().isEmpty()
            && uri.getRawQuery() == null
            && uri.getRawFragment() == null) {
          return trimmed;
        }
      } catch (URISyntaxException e) {
        // refused below, with the setting's name
      }
      throw new IllegalArgumentException(SecurityConstants.DPOP_PUBLIC_URL_INVALID.formatted(url));
    }
  }

  /**
   * An issuer whose tokens are accepted: its tokens must name {@code audience}, and only the realm
   * {@code roles} listed here count; any other role its tokens carry is dropped, so one unit's
   * Keycloak can't grant another's roles. Which caller holds which role is granted in that Keycloak
   * alone.
   *
   * @param uri the issuer, as its tokens' {@code iss} says, e.g. a Keycloak realm's URL
   * @param audience the audience its tokens must name: this API
   * @param roles the realm roles this issuer may grant
   * @param jwkSetUri where its keys are fetched, when the app reaches the issuer by another address
   *     than its tokens' {@code iss}, such as Keycloak inside the network; unset, from the issuer's
   *     discovery document
   */
  public record Issuer(
      String uri, String audience, List<String> roles, @Nullable String jwkSetUri) {

    void check() {
      if (uri == null
          || uri.isBlank()
          || audience == null
          || audience.isBlank()
          || roles == null
          || roles.isEmpty()) {
        throw new IllegalArgumentException(SecurityConstants.ISSUER_INCOMPLETE.formatted(uri));
      }
    }
  }
}
