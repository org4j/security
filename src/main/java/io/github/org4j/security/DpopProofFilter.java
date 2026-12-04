package io.github.org4j.security;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.oauth2.jwt.JwtException;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.security.web.util.matcher.RequestMatcher;
import org.springframework.web.filter.OncePerRequestFilter;

/** On a proof route, lets a request on only with a valid proof, and keeps its key's thumbprint. */
final class DpopProofFilter extends OncePerRequestFilter {

  private final RequestMatcher proofRoutes;
  private final DpopProofs proofs;
  private final AuthenticationEntryPoint unauthenticated;

  DpopProofFilter(
      RequestMatcher proofRoutes, DpopProofs proofs, AuthenticationEntryPoint unauthenticated) {
    this.proofRoutes = proofRoutes;
    this.proofs = proofs;
    this.unauthenticated = DpopProofs.challenged(unauthenticated);
  }

  @Override
  protected boolean shouldNotFilter(HttpServletRequest request) {
    return !proofRoutes.matches(request);
  }

  @Override
  protected void doFilterInternal(
      HttpServletRequest request, HttpServletResponse response, FilterChain chain)
      throws ServletException, IOException {
    String thumbprint;
    try {
      thumbprint = proofs.verify(request);
    } catch (JwtException e) {
      unauthenticated.commence(request, response, new BadCredentialsException(e.getMessage(), e));
      return;
    }
    request.setAttribute(SecurityConstants.KEY_THUMBPRINT_ATTRIBUTE, thumbprint);
    chain.doFilter(request, response);
  }
}
