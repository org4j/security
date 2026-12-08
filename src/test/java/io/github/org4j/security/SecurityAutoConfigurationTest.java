package io.github.org4j.security;

import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.x509;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.autoconfigure.EnableAutoConfiguration;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.oauth2.jwt.BadJwtException;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.context.WebApplicationContext;

@SpringBootTest(
    classes = SecurityAutoConfigurationTest.App.class,
    properties = {
      "spring.config.import=classpath:properties/error-exception.yaml",
      "org4j.security.public-routes[0]=POST /signup",
      "org4j.security.public-routes[1]=/docs/**",
      "org4j.security.public-routes[2]=put /lowercase",
      "org4j.security.signed-in-routes[0]=/session",
      "org4j.security.roles[/admin/**]=ADMIN",
      "org4j.security.roles[/me/**]=PARTNER",
      "org4j.security.roles[/shared/**]=ADMIN, PARTNER",
      "org4j.security.client-certificates[/internal/tickets]=CN=keycloak"
    })
class SecurityAutoConfigurationTest {

  @Configuration
  @EnableAutoConfiguration
  static class App {

    @Bean
    JwtDecoder jwtDecoder() {
      return token -> {
        if (!List.of("admin", "partner", "other").contains(token)) {
          throw new BadJwtException("bad token");
        }
        return Jwt.withTokenValue(token)
            .header("alg", "none")
            .claim("preferred_username", token)
            .claim("realm_access", Map.of("roles", List.of(token)))
            .issuedAt(Instant.now())
            .expiresAt(Instant.now().plusSeconds(60))
            .build();
      };
    }

    @RestController
    static class Endpoints {
      @PostMapping("/signup")
      String signup() {
        return "ok";
      }

      @PutMapping("/lowercase")
      String lowercase() {
        return "ok";
      }

      @GetMapping("/docs/caller")
      String caller() {
        return CurrentUser.name() + " " + CurrentUser.hasRealmRole("anonymous");
      }

      @GetMapping({
        "/signup",
        "/admin/x",
        "/me/x",
        "/shared/x",
        "/other",
        "/docs/x",
        "/session",
        "/internal/tickets"
      })
      String any() {
        return "ok";
      }

      @PreAuthorize("hasRole('ADMIN')")
      @GetMapping("/shared/admin-only")
      String adminOnly() {
        return "ok";
      }
    }
  }

  @Autowired WebApplicationContext context;
  MockMvc mvc;

  @BeforeEach
  void mvc() {
    mvc =
        MockMvcBuilders.webAppContextSetup(context)
            .apply(SecurityMockMvcConfigurers.springSecurity())
            .build();
  }

  @Test
  void publicRoutesNeedNoTokenAndMayBeLimitedToOneMethod() throws Exception {
    mvc.perform(post("/signup")).andExpect(status().isOk());
    mvc.perform(get("/docs/x")).andExpect(status().isOk());
    mvc.perform(get("/signup")).andExpect(status().isUnauthorized());
  }

  @Test
  void aClientCertificateRouteLetsOnlyItsClientInWithoutAToken() throws Exception {
    mvc.perform(get("/internal/tickets").with(x509("tls/keycloak.pem"))).andExpect(status().isOk());
    mvc.perform(get("/internal/tickets").with(x509("tls/other.pem")))
        .andExpect(status().isForbidden())
        .andExpect(jsonPath("$.code").value("FORBIDDEN"));
    mvc.perform(get("/internal/tickets")).andExpect(status().isForbidden());
    mvc.perform(get("/internal/tickets").header("Authorization", "Bearer admin"))
        .andExpect(status().isForbidden());
  }

  @Test
  void aRoutesMethodMayBeWrittenInLowerCase() throws Exception {
    mvc.perform(put("/lowercase")).andExpect(status().isOk());
  }

  @Test
  void onAPublicRouteWithoutATokenThereIsNoCaller() throws Exception {
    mvc.perform(get("/docs/caller")).andExpect(content().string("null false"));
  }

  @Test
  void aPublicRouteIgnoresAStaleToken() throws Exception {
    mvc.perform(post("/signup").header("Authorization", "Bearer garbage"))
        .andExpect(status().isOk());
    mvc.perform(get("/docs/x").header("Authorization", "Bearer garbage"))
        .andExpect(status().isOk());
  }

  @Test
  void aSignedInRouteNeedsATokenButNoRole() throws Exception {
    mvc.perform(get("/session").header("Authorization", "Bearer other")).andExpect(status().isOk());
    mvc.perform(get("/session")).andExpect(status().isUnauthorized());
    mvc.perform(get("/session").header("Authorization", "Bearer garbage"))
        .andExpect(status().isUnauthorized());
  }

  @Test
  void eachRouteNeedsItsRole() throws Exception {
    mvc.perform(get("/admin/x").header("Authorization", "Bearer admin")).andExpect(status().isOk());
    mvc.perform(get("/me/x").header("Authorization", "Bearer partner")).andExpect(status().isOk());
    mvc.perform(get("/admin/x").header("Authorization", "Bearer partner"))
        .andExpect(status().isForbidden())
        .andExpect(jsonPath("$.code").value("FORBIDDEN"));
  }

  @Test
  void aRouteMayAdmitSeveralRoles() throws Exception {
    mvc.perform(get("/shared/x").header("Authorization", "Bearer admin"))
        .andExpect(status().isOk());
    mvc.perform(get("/shared/x").header("Authorization", "Bearer partner"))
        .andExpect(status().isOk());
    mvc.perform(get("/shared/x").header("Authorization", "Bearer other"))
        .andExpect(status().isForbidden())
        .andExpect(jsonPath("$.code").value("FORBIDDEN"));
    mvc.perform(get("/shared/x")).andExpect(status().isUnauthorized());
  }

  @Test
  void aRouteWithABlankRoleStopsStartup() {
    assertThatThrownBy(
            () ->
                new SecurityProperties(
                    List.of(), List.of(), roles("/x/**", List.of("ADMIN", " ")), List.of(), null))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("/x/**");
    assertThatThrownBy(
            () ->
                new SecurityProperties(
                    List.of(), List.of(), roles("/x/**", List.of()), List.of(), null))
        .isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void aClientCertificateRouteWithAnInvalidSubjectStopsStartup() {
    LinkedHashMap<String, String> clients = new java.util.LinkedHashMap<String, String>();
    clients.put("/internal/**", "not a subject");
    assertThatThrownBy(
            () ->
                new SecurityProperties(
                    List.of(),
                    List.of(),
                    new java.util.LinkedHashMap<>(),
                    List.of(),
                    null,
                    new SecurityProperties.Dpop(List.of(), false, null, List.of()),
                    clients))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("/internal/**");
  }

  @Test
  void anSslBundleWithoutTrustedIssuersStopsStartup() {
    assertThatThrownBy(
            () ->
                new SecurityProperties(
                    List.of(), List.of(), roles("/x/**", List.of("A")), List.of(), "ca"))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage(SecurityConstants.SSL_BUNDLE_WITHOUT_ISSUERS);
  }

  private static java.util.LinkedHashMap<String, List<String>> roles(
      String route, List<String> names) {
    LinkedHashMap<String, List<String>> roles = new java.util.LinkedHashMap<String, List<String>>();
    roles.put(route, names);
    return roles;
  }

  @Test
  void anOperationMayNarrowItsRouteToOneRole() throws Exception {
    mvc.perform(get("/shared/admin-only").header("Authorization", "Bearer admin"))
        .andExpect(status().isOk());
    mvc.perform(get("/shared/admin-only").header("Authorization", "Bearer partner"))
        .andExpect(status().isForbidden())
        .andExpect(jsonPath("$.code").value("FORBIDDEN"));
  }

  @Test
  void noOrBadTokenIsA401Problem() throws Exception {
    mvc.perform(get("/admin/x"))
        .andExpect(status().isUnauthorized())
        .andExpect(jsonPath("$.code").value("UNAUTHORIZED"));
    mvc.perform(get("/admin/x").header("Authorization", "Bearer forged"))
        .andExpect(status().isUnauthorized());
  }

  @Test
  void anythingNotListedIsRefused() throws Exception {
    mvc.perform(get("/other").header("Authorization", "Bearer admin"))
        .andExpect(status().isForbidden());
  }
}
