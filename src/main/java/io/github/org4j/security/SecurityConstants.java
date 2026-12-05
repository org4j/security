package io.github.org4j.security;

import java.time.Duration;

public final class SecurityConstants {

  public static final String PROPERTIES_PREFIX = "org4j.security";

  static final String USERNAME_CLAIM = "preferred_username";

  static final String CLIENT_CLAIM = "azp";

  static final String REALM_ACCESS_CLAIM = "realm_access";
  static final String ROLES = "roles";
  static final String ROLE_PREFIX = "ROLE_";

  static final String ROLE_MISSING = "Route %s needs at least one realm role, none blank";

  static final String ISSUER_INCOMPLETE =
      "Trusted issuer %s needs its uri, audience and the roles it may grant";

  static final String ISSUER_NOT_TRUSTED = "The token's issuer is not trusted";

  static final String ISSUER_TWICE = "Trusted issuer %s is listed twice";

  static final String ISSUERS_AND_ISSUER_URI =
      "Set org4j.security.issuers or spring.security.oauth2.resourceserver.jwt.issuer-uri, not both";

  static final String SSL_BUNDLE_WITHOUT_ISSUERS =
      "org4j.security.ssl-bundle needs org4j.security.issuers";

  static final String BOOT_ISSUER_URI = "spring.security.oauth2.resourceserver.jwt.issuer-uri";

  static final String DPOP = "DPoP";
  static final String DPOP_SCHEME = "DPoP ";
  static final String DPOP_CHALLENGE = "DPoP error=\"invalid_dpop_proof\", algs=\"ES256\"";
  static final String INVALID_DPOP_PROOF = "invalid_dpop_proof";
  static final String DPOP_ALGORITHM = "ES256";
  static final String ALG_HEADER = "alg";
  static final String JWK_HEADER = "jwk";
  static final String CNF_CLAIM = "cnf";
  static final String JKT = "jkt";
  static final String KEY_THUMBPRINT_ATTRIBUTE = "io.github.org4j.security.keyThumbprint";
  static final String NO_CALLER = "The request has no caller";
  static final String NO_KEY = "The request has no DPoP key";
  static final String CLIENT_CERTIFICATES_ATTRIBUTE = "jakarta.servlet.request.X509Certificate";
  static final String NOT_THE_CLIENT = "The client certificate is not the one the route is for";
  static final String CLIENT_SUBJECT_INVALID = "Route %s names no valid certificate subject: %s";
  static final String DPOP_REPLAYS_BEAN = "org4jDpopReplays";
  static final String DPOP_REPLAY_KIND = "dpop-proof";
  static final Duration DPOP_REPLAY_TTL = Duration.ofMinutes(2);
  static final String DPOP_TAKE_SCRIPT =
      "return redis.call('SET', KEYS[1], '1', 'NX', 'PX', ARGV[1]) and 1 or 0";
  static final String DPOP_HASH = "SHA-256";
  static final String VALKEY_AUTO_CONFIGURATION = "io.github.org4j.valkey.ValkeyAutoConfiguration";
  static final String VALKEY_KEYS = "io.github.org4j.valkey.ValkeyKeys";

  static final String DPOP_BEARER_ROUTES_WITHOUT_REQUIRED =
      "org4j.security.dpop.bearer-routes needs org4j.security.dpop.required";

  static final String DPOP_PUBLIC_URL_MISSING =
      "org4j.security.dpop.proof-routes and org4j.security.dpop.required need"
          + " org4j.security.dpop.public-url, the address clients call";
  static final String DPOP_PUBLIC_URL_INVALID =
      "org4j.security.dpop.public-url %s must be an absolute address without a path";
  static final String DPOP_WITHOUT_VALKEY =
      "DPoP proofs are remembered in Valkey so each works once: add org4j's valkey library";
  static final String DPOP_WITHOUT_DECODER =
      "org4j.security.dpop.required needs a JwtDecoder (Boot's issuer-uri) or org4j.security.issuers";
  static final String DPOP_PROOF_MISSING = "Exactly one DPoP proof is needed";
  static final String DPOP_ONLY_ES256 = "A DPoP proof must be signed with ES256";

  static final String METHOD_SEPARATOR = " ";

  public static final String SERVICE_TOKENS_PREFIX = "org4j.security.service-tokens";

  static final String ROUTES_IN_CONFIGURATION =
      "A Customizer<HttpSecurity> set route rules; they belong in org4j.security.roles and"
          + " org4j.security.public-routes, and a customizer adds filters only";
  static final String HTTP_CLIENT_FACTORY =
      "org.springframework.boot.http.client.ClientHttpRequestFactoryBuilder";
  static final String DEFAULT_TOKEN_CONNECT_TIMEOUT = "5s";
  static final String DEFAULT_TOKEN_READ_TIMEOUT = "10s";
  static final String INVALID_TOKEN = "error=\"invalid_token\"";

  static final String SERVICE_PRINCIPAL = "service-tokens";

  static final String SERVICE_AUTHORITY = "ROLE_SERVICE";
  static final String BOOT_OAUTH2_CLIENT =
      "org.springframework.boot.security.oauth2.client.autoconfigure.OAuth2ClientAutoConfiguration";
  static final String CLIENT_REGISTRATIONS =
      "org.springframework.security.oauth2.client.registration.ClientRegistrationRepository";
  static final String SERVICE_GROUP_CONFIGURER =
      "org.springframework.web.client.support.RestClientHttpServiceGroupConfigurer";

  static final String BOOT_WEB_SECURITY =
      "org.springframework.boot.security.autoconfigure.web.servlet.ServletWebSecurityAutoConfiguration";
  static final String BOOT_MANAGEMENT_SECURITY =
      "org.springframework.boot.security.autoconfigure.actuate.web.servlet.ManagementWebSecurityAutoConfiguration";

  static final String BOOT_OAUTH2_CLIENT_SECURITY =
      "org.springframework.boot.security.oauth2.client.autoconfigure.servlet.OAuth2ClientWebSecurityAutoConfiguration";

  static final String BOOT_RESOURCE_SERVER_SECURITY =
      "org.springframework.boot.security.oauth2.server.resource.autoconfigure.web.OAuth2ResourceServerWebSecurityAutoConfiguration";

  static final String HTTPS = "https";

  static final String HTTP = "http";

  static final int HTTPS_PORT = 443;

  static final int HTTP_PORT = 80;

  private SecurityConstants() {}
}
