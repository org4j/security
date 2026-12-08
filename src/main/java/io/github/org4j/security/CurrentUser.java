package io.github.org4j.security;

import org.jspecify.annotations.Nullable;
import org.springframework.security.authentication.AuthenticationCredentialsNotFoundException;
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
    Authentication caller = caller();
    return caller == null ? null : caller.getName();
  }

  public static @Nullable String id() {
    return caller() instanceof JwtAuthenticationToken token ? token.getToken().getSubject() : null;
  }

  /** The caller's subject; without one, a refusal the error library answers with 401. */
  public static String requiredId() {
    String id = id();
    if (id == null) {
      throw new AuthenticationCredentialsNotFoundException(SecurityConstants.NO_CALLER);
    }
    return id;
  }

  public static @Nullable String clientId() {
    return caller() instanceof JwtAuthenticationToken token
        ? token.getToken().getClaimAsString(SecurityConstants.CLIENT_CLAIM)
        : null;
  }

  public static boolean hasRealmRole(String realmRole) {
    Authentication caller = caller();
    if (caller == null) {
      return false;
    }
    String wanted = KeycloakJwtConverter.authority(realmRole);
    return caller.getAuthorities().stream()
        .anyMatch(authority -> wanted.equals(authority.getAuthority()));
  }

  public static @Nullable String keyThumbprint() {
    RequestAttributes attributes = RequestContextHolder.getRequestAttributes();
    return attributes != null
            && attributes.getAttribute(
                    SecurityConstants.KEY_THUMBPRINT_ATTRIBUTE, RequestAttributes.SCOPE_REQUEST)
                instanceof String thumbprint
        ? thumbprint
        : null;
  }

  /** The DPoP key's thumbprint; without one, a refusal the error library answers with 401. */
  public static String requiredKeyThumbprint() {
    String thumbprint = keyThumbprint();
    if (thumbprint == null) {
      throw new AuthenticationCredentialsNotFoundException(SecurityConstants.NO_KEY);
    }
    return thumbprint;
  }

  private static @Nullable Authentication caller() {
    Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
    return authentication == null || TRUST.isAnonymous(authentication) ? null : authentication;
  }
}
