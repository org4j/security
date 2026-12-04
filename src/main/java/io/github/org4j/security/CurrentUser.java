package io.github.org4j.security;

import org.jspecify.annotations.Nullable;
import org.springframework.security.authentication.AuthenticationTrustResolver;
import org.springframework.security.authentication.AuthenticationTrustResolverImpl;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.web.context.request.RequestAttributes;
import org.springframework.web.context.request.RequestContextHolder;

public final class CurrentUser {

  private static final AuthenticationTrustResolver TRUST = new AuthenticationTrustResolverImpl();

  private CurrentUser() {}

  public static @Nullable String name() {
    var caller = caller();
    return caller == null ? null : caller.getName();
  }

  public static @Nullable String id() {
    return caller() instanceof JwtAuthenticationToken token ? token.getToken().getSubject() : null;
  }

  public static @Nullable String clientId() {
    return caller() instanceof JwtAuthenticationToken token
        ? token.getToken().getClaimAsString(SecurityConstants.CLIENT_CLAIM)
        : null;
  }

  public static boolean hasRealmRole(String realmRole) {
    var caller = caller();
    if (caller == null) {
      return false;
    }
    var wanted = KeycloakJwtConverter.authority(realmRole);
    return caller.getAuthorities().stream()
        .anyMatch(authority -> wanted.equals(authority.getAuthority()));
  }

  public static @Nullable String keyThumbprint() {
    var attributes = RequestContextHolder.getRequestAttributes();
    return attributes != null
            && attributes.getAttribute(
                    SecurityConstants.KEY_THUMBPRINT_ATTRIBUTE, RequestAttributes.SCOPE_REQUEST)
                instanceof String thumbprint
        ? thumbprint
        : null;
  }

  private static @Nullable Authentication caller() {
    var authentication = SecurityContextHolder.getContext().getAuthentication();
    return authentication == null || TRUST.isAnonymous(authentication) ? null : authentication;
  }
}
