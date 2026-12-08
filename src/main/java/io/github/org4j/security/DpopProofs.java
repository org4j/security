package io.github.org4j.security;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.jwk.JWK;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpServletResponseWrapper;
import java.text.ParseException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.jspecify.annotations.Nullable;
import org.springframework.cache.Cache;
import org.springframework.http.HttpHeaders;
import org.springframework.security.authentication.AuthenticationManagerResolver;
import org.springframework.security.authentication.ProviderManager;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.jwt.BadJwtException;
import org.springframework.security.oauth2.jwt.DPoPProofContext;
import org.springframework.security.oauth2.jwt.DPoPProofJwtDecoderFactory;
import org.springframework.security.oauth2.jwt.DPoPProofReplayValidator;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.DPoPAuthenticationProvider;
import org.springframework.security.oauth2.server.resource.authentication.DPoPAuthenticationToken;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.security.web.authentication.AuthenticationEntryPointFailureHandler;
import org.springframework.security.web.authentication.AuthenticationFilter;
import org.springframework.security.web.context.RequestAttributeSecurityContextRepository;
import org.springframework.security.web.util.matcher.RequestMatcher;

/**
 * Spring Security's DPoP checks, made stricter: ES256 only, each proof taken once in Valkey, and
 * {@code htu} checked against the public address clients call.
 */
final class DpopProofs {

  private final DPoPProofJwtDecoderFactory verifiers;
  private final String publicUrl;

  private DpopProofs(DPoPProofJwtDecoderFactory verifiers, String publicUrl) {
    this.verifiers = verifiers;
    this.publicUrl = publicUrl;
  }

  static DpopProofs create(SecurityProperties.Dpop dpop, @Nullable Cache replays) {
    String publicUrl = dpop.publicUrl();
    if (publicUrl == null) {
      throw new IllegalStateException(SecurityConstants.DPOP_PUBLIC_URL_MISSING);
    }
    if (replays == null) {
      throw new IllegalStateException(SecurityConstants.DPOP_WITHOUT_VALKEY);
    }
    DPoPProofJwtDecoderFactory verifiers = new DPoPProofJwtDecoderFactory();
    verifiers.setJwtValidatorFactory(
        DPoPProofJwtDecoderFactory.createDefaultJwtValidatorFactory(
            List.of(new DPoPProofReplayValidator(replays), DpopProofs::es256)));
    return new DpopProofs(verifiers, publicUrl);
  }

  /**
   * Checks the one proof of a request that carries no token.
   *
   * @return the thumbprint of the proof's key
   * @throws BadJwtException if there is no single valid proof
   */
  String verify(HttpServletRequest request) {
    String proof = proof(request);
    DPoPProofContext context =
        DPoPProofContext.withDPoPProof(proof)
            .method(request.getMethod())
            .targetUri(targetUri(request))
            .build();
    return thumbprint(verifiers.createDecoder(context).decode(proof));
  }

  /**
   * Signs in a request whose token is sent as {@code Authorization: DPoP}, if its proof is right
   * and the token is bound to the proof's key; checks the token with {@code tokens}.
   */
  AuthenticationFilter tokenFilter(
      AuthenticationManagerResolver<HttpServletRequest> tokens,
      RequestMatcher proofRoutes,
      AuthenticationEntryPoint unauthenticated) {
    AuthenticationManagerResolver<HttpServletRequest> managers =
        request -> {
          DPoPAuthenticationProvider provider =
              new DPoPAuthenticationProvider(tokens.resolve(request));
          provider.setDPoPProofVerifierFactory(verifiers);
          return new ProviderManager(provider);
        };
    AuthenticationFilter filter =
        new AuthenticationFilter(
            managers,
            request -> {
              String token = token(request);
              return token == null
                  ? null
                  : new DPoPAuthenticationToken(
                      token, proof(request), request.getMethod(), targetUri(request));
            });
    filter.setRequestMatcher(request -> !proofRoutes.matches(request) && token(request) != null);
    filter.setSuccessHandler(
        (request, response, authentication) -> {
          if (authentication instanceof JwtAuthenticationToken jwt) {
            request.setAttribute(SecurityConstants.KEY_THUMBPRINT_ATTRIBUTE, jkt(jwt.getToken()));
          }
        });
    filter.setFailureHandler(
        new AuthenticationEntryPointFailureHandler(challenged(unauthenticated)));
    filter.setSecurityContextRepository(new RequestAttributeSecurityContextRepository());
    return filter;
  }

  /** The app's own 401, with a DPoP challenge (RFC 9449 7.1) in place of its Bearer one. */
  static AuthenticationEntryPoint challenged(AuthenticationEntryPoint unauthenticated) {
    return (request, response, failure) -> {
      response.setHeader(HttpHeaders.WWW_AUTHENTICATE, SecurityConstants.DPOP_CHALLENGE);
      unauthenticated.commence(request, new KeepsChallenge(response), failure);
    };
  }

  private static final class KeepsChallenge extends HttpServletResponseWrapper {

    KeepsChallenge(HttpServletResponse response) {
      super(response);
    }

    @Override
    public void setHeader(String name, @Nullable String value) {
      if (!HttpHeaders.WWW_AUTHENTICATE.equalsIgnoreCase(name)) {
        super.setHeader(name, value);
      }
    }

    @Override
    public void addHeader(String name, @Nullable String value) {
      if (!HttpHeaders.WWW_AUTHENTICATE.equalsIgnoreCase(name)) {
        super.addHeader(name, value);
      }
    }
  }

  private String targetUri(HttpServletRequest request) {
    return publicUrl + request.getRequestURI();
  }

  private static String proof(HttpServletRequest request) {
    ArrayList<String> proofs = Collections.list(request.getHeaders(SecurityConstants.DPOP));
    if (proofs.size() != 1) {
      throw new BadJwtException(SecurityConstants.DPOP_PROOF_MISSING);
    }
    return proofs.getFirst();
  }

  private static @Nullable String token(HttpServletRequest request) {
    String authorization = request.getHeader(HttpHeaders.AUTHORIZATION);
    String scheme = SecurityConstants.DPOP_SCHEME;
    return authorization != null && authorization.regionMatches(true, 0, scheme, 0, scheme.length())
        ? authorization.substring(scheme.length()).trim()
        : null;
  }

  private static OAuth2TokenValidatorResult es256(Jwt proof) {
    return SecurityConstants.DPOP_ALGORITHM.equals(
            String.valueOf(proof.getHeaders().get(SecurityConstants.ALG_HEADER)))
        ? OAuth2TokenValidatorResult.success()
        : OAuth2TokenValidatorResult.failure(
            new OAuth2Error(
                SecurityConstants.INVALID_DPOP_PROOF, SecurityConstants.DPOP_ONLY_ES256, null));
  }

  private static String thumbprint(Jwt proof) {
    if (!(proof.getHeaders().get(SecurityConstants.JWK_HEADER) instanceof Map<?, ?> jwk)) {
      throw new BadJwtException(SecurityConstants.INVALID_DPOP_PROOF);
    }
    LinkedHashMap<String, Object> json = new LinkedHashMap<String, Object>();
    jwk.forEach((name, value) -> json.put(String.valueOf(name), value));
    try {
      return JWK.parse(json).computeThumbprint().toString();
    } catch (ParseException | JOSEException e) {
      throw new BadJwtException(SecurityConstants.INVALID_DPOP_PROOF, e);
    }
  }

  private static @Nullable String jkt(Jwt token) {
    return token.getClaims().get(SecurityConstants.CNF_CLAIM) instanceof Map<?, ?> cnf
            && cnf.get(SecurityConstants.JKT) instanceof String jkt
        ? jkt
        : null;
  }
}
