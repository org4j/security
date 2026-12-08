package io.github.org4j.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.authentication.AuthenticationCredentialsNotFoundException;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

class CurrentUserTest {

  @AfterEach
  void clear() {
    SecurityContextHolder.clearContext();
  }

  @Test
  void noAuthenticationGivesNull() {
    SecurityContextHolder.clearContext();
    assertThat(CurrentUser.name()).isNull();
    assertThat(CurrentUser.clientId()).isNull();
    assertThat(CurrentUser.id()).isNull();
  }

  @Test
  void theAnonymousStandInIsNoCaller() {
    SecurityContextHolder.getContext()
        .setAuthentication(
            new AnonymousAuthenticationToken(
                "key", "anonymousUser", AuthorityUtils.createAuthorityList("ROLE_ANONYMOUS")));
    assertThat(CurrentUser.name()).isNull();
    assertThat(CurrentUser.hasRealmRole("anonymous")).isFalse();
  }

  @Test
  void theIdIsTheTokensSubject() {
    Jwt jwt =
        Jwt.withTokenValue("t")
            .header("alg", "none")
            .subject("4f9c2c1e-0000-4000-8000-000000000001")
            .build();
    SecurityContextHolder.getContext().setAuthentication(new JwtAuthenticationToken(jwt));
    assertThat(CurrentUser.id()).isEqualTo("4f9c2c1e-0000-4000-8000-000000000001");
    assertThat(CurrentUser.requiredId()).isEqualTo("4f9c2c1e-0000-4000-8000-000000000001");
  }

  @Test
  void aRequiredCallerOrKeyThatIsMissingIsARefusal() {
    assertThatThrownBy(CurrentUser::requiredId)
        .isInstanceOf(AuthenticationCredentialsNotFoundException.class);
    assertThatThrownBy(CurrentUser::requiredKeyThumbprint)
        .isInstanceOf(AuthenticationCredentialsNotFoundException.class);
  }

  @Test
  void aRequiredKeyIsTheOneTheRequestCarries() {
    MockHttpServletRequest request = new MockHttpServletRequest();
    request.setAttribute(SecurityConstants.KEY_THUMBPRINT_ATTRIBUTE, "thumbprint");
    RequestContextHolder.setRequestAttributes(new ServletRequestAttributes(request));
    try {
      assertThat(CurrentUser.requiredKeyThumbprint()).isEqualTo("thumbprint");
    } finally {
      RequestContextHolder.resetRequestAttributes();
    }
  }

  @Test
  void aRealmRoleIsAskedForByItsKeycloakName() {
    Jwt jwt =
        Jwt.withTokenValue("t")
            .header("alg", "none")
            .claim("realm_access", Map.of("roles", List.of("merchant-admin")))
            .build();
    SecurityContextHolder.getContext().setAuthentication(new KeycloakJwtConverter().convert(jwt));
    assertThat(CurrentUser.hasRealmRole("merchant-admin")).isTrue();
    assertThat(CurrentUser.hasRealmRole("admin")).isFalse();
    SecurityContextHolder.clearContext();
    assertThat(CurrentUser.hasRealmRole("merchant-admin")).isFalse();
  }
}
