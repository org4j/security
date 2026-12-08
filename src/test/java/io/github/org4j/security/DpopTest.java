package io.github.org4j.security;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.Map;
import java.util.UUID;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.autoconfigure.EnableAutoConfiguration;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.cache.Cache;
import org.springframework.cache.concurrent.ConcurrentMapCache;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.oauth2.jwt.BadJwtException;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.context.WebApplicationContext;

@SpringBootTest(
    classes = DpopTest.App.class,
    properties = {
      "spring.config.import=classpath:properties/error-exception.yaml",
      "org4j.security.dpop.public-url=https://api.example.test",
      "org4j.security.dpop.proof-routes[0]=POST /codes",
      "org4j.security.dpop.required=true",
      "org4j.security.dpop.bearer-routes[0]=/staff/**",
      "org4j.security.signed-in-routes[0]=/me",
      "org4j.security.signed-in-routes[1]=/staff/**"
    })
class DpopTest {

  private static final String PUBLIC = "https://api.example.test";
  private static final String BOUND = "bound:";
  private static final String UNBOUND = "unbound";

  @Configuration
  @EnableAutoConfiguration
  static class App {

    // An access token "bound:<thumbprint>" is bound to that key, as Keycloak's cnf.jkt says;
    // "unbound" is bound to none.
    @Bean
    JwtDecoder jwtDecoder() {
      return token -> {
        if (!token.startsWith(BOUND) && !token.equals(UNBOUND)) {
          throw new BadJwtException("bad token");
        }
        Jwt.Builder jwt =
            Jwt.withTokenValue(token)
                .header("alg", "RS256")
                .claim("preferred_username", "aziz")
                .issuedAt(Instant.now())
                .expiresAt(Instant.now().plusSeconds(60));
        if (token.startsWith(BOUND)) {
          jwt.claim("cnf", Map.of("jkt", token.substring(BOUND.length())));
        }
        return jwt.build();
      };
    }

    // Valkey's SET NX stands in as Spring's map cache; ReplayCacheIT runs the real one.
    @Bean(SecurityConstants.DPOP_REPLAYS_BEAN)
    Cache org4jDpopReplays() {
      return new ConcurrentMapCache(SecurityConstants.DPOP_REPLAY_KIND);
    }

    @RestController
    static class Endpoints {
      @PostMapping("/codes")
      @Nullable String codes() {
        return CurrentUser.keyThumbprint();
      }

      @GetMapping({"/me", "/staff/me"})
      String me() {
        return CurrentUser.name() + " " + CurrentUser.keyThumbprint();
      }
    }
  }

  @Autowired WebApplicationContext context;
  MockMvc mvc;
  ECKey key;

  @BeforeEach
  void setUp() throws Exception {
    mvc =
        MockMvcBuilders.webAppContextSetup(context)
            .apply(SecurityMockMvcConfigurers.springSecurity())
            .build();
    key = new ECKeyGenerator(Curve.P_256).generate();
  }

  @Test
  void aProofRouteGivesTheAppTheKeysThumbprint() throws Exception {
    mvc.perform(post("/codes").header("DPoP", proof(key, "POST", PUBLIC + "/codes", null)))
        .andExpect(status().isOk())
        .andExpect(content().string(thumbprint(key)));
  }

  @Test
  void aProofRouteWithoutAProofIsRefused() throws Exception {
    mvc.perform(post("/codes"))
        .andExpect(status().isUnauthorized())
        .andExpect(header().string("WWW-Authenticate", org.hamcrest.Matchers.startsWith("DPoP")));
  }

  @Test
  void aProofForAnotherMethodOrAddressIsRefused() throws Exception {
    mvc.perform(post("/codes").header("DPoP", proof(key, "GET", PUBLIC + "/codes", null)))
        .andExpect(status().isUnauthorized());
    mvc.perform(
            post("/codes").header("DPoP", proof(key, "POST", "http://customer:8100/codes", null)))
        .andExpect(status().isUnauthorized());
  }

  @Test
  void anOldProofIsRefused() throws Exception {
    String old = proof(key, "POST", PUBLIC + "/codes", null, Instant.now().minusSeconds(300));
    mvc.perform(post("/codes").header("DPoP", old)).andExpect(status().isUnauthorized());
  }

  @Test
  void aProofWorksOnce() throws Exception {
    String once = proof(key, "POST", PUBLIC + "/codes", null);
    mvc.perform(post("/codes").header("DPoP", once)).andExpect(status().isOk());
    mvc.perform(post("/codes").header("DPoP", once)).andExpect(status().isUnauthorized());
  }

  @Test
  void onlyEs256ProofsAreTaken() throws Exception {
    RSAKey rsa = new RSAKeyGenerator(2048).generate();
    JWSHeader header =
        new JWSHeader.Builder(JWSAlgorithm.RS256)
            .type(new JOSEObjectType("dpop+jwt"))
            .jwk(rsa.toPublicJWK())
            .build();
    SignedJWT jwt = new SignedJWT(header, claims("POST", PUBLIC + "/codes", null, Instant.now()));
    jwt.sign(new RSASSASigner(rsa));
    mvc.perform(post("/codes").header("DPoP", jwt.serialize()))
        .andExpect(status().isUnauthorized());
  }

  @Test
  void aBoundTokenWithItsKeysProofSignsIn() throws Exception {
    String token = BOUND + thumbprint(key);
    mvc.perform(
            get("/me")
                .header("Authorization", "DPoP " + token)
                .header("DPoP", proof(key, "GET", PUBLIC + "/me", token)))
        .andExpect(status().isOk())
        .andExpect(content().string("aziz " + thumbprint(key)));
  }

  @Test
  void aBearerTokenIsRefusedWhenDpopIsRequired() throws Exception {
    mvc.perform(get("/me").header("Authorization", "Bearer " + BOUND + thumbprint(key)))
        .andExpect(status().isUnauthorized());
  }

  @Test
  void aBearerTokenSignsInOnABearerRoute() throws Exception {
    mvc.perform(get("/staff/me").header("Authorization", "Bearer " + UNBOUND))
        .andExpect(status().isOk())
        .andExpect(content().string("aziz null"));
  }

  @Test
  void anUnboundTokenIsRefusedOffTheBearerRoutes() throws Exception {
    mvc.perform(get("/me").header("Authorization", "Bearer " + UNBOUND))
        .andExpect(status().isUnauthorized());
  }

  @Test
  void aTokenBoundToAnotherKeyIsRefused() throws Exception {
    ECKey other = new ECKeyGenerator(Curve.P_256).generate();
    String token = BOUND + thumbprint(other);
    mvc.perform(
            get("/me")
                .header("Authorization", "DPoP " + token)
                .header("DPoP", proof(key, "GET", PUBLIC + "/me", token)))
        .andExpect(status().isUnauthorized());
  }

  @Test
  void aProofWithoutTheTokensHashIsRefused() throws Exception {
    String token = BOUND + thumbprint(key);
    mvc.perform(
            get("/me")
                .header("Authorization", "DPoP " + token)
                .header("DPoP", proof(key, "GET", PUBLIC + "/me", null)))
        .andExpect(status().isUnauthorized());
  }

  private static String proof(ECKey key, String method, String url, @Nullable String token)
      throws Exception {
    return proof(key, method, url, token, Instant.now());
  }

  private static String proof(
      ECKey key, String method, String url, @Nullable String token, Instant issuedAt)
      throws Exception {
    JWSHeader header =
        new JWSHeader.Builder(JWSAlgorithm.ES256)
            .type(new JOSEObjectType("dpop+jwt"))
            .jwk(key.toPublicJWK())
            .build();
    SignedJWT jwt = new SignedJWT(header, claims(method, url, token, issuedAt));
    jwt.sign(new ECDSASigner(key));
    return jwt.serialize();
  }

  private static JWTClaimsSet claims(
      String method, String url, @Nullable String token, Instant issuedAt) throws Exception {
    JWTClaimsSet.Builder claims =
        new JWTClaimsSet.Builder()
            .jwtID(UUID.randomUUID().toString())
            .claim("htm", method)
            .claim("htu", url)
            .issueTime(Date.from(issuedAt));
    if (token != null) {
      byte[] hash =
          MessageDigest.getInstance("SHA-256").digest(token.getBytes(StandardCharsets.US_ASCII));
      claims.claim("ath", Base64.getUrlEncoder().withoutPadding().encodeToString(hash));
    }
    return claims.build();
  }

  private static String thumbprint(ECKey key) throws Exception {
    return key.computeThumbprint().toString();
  }
}
