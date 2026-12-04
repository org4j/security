package io.github.org4j.security;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.security.cert.X509Certificate;
import java.util.LinkedHashMap;
import java.util.Map;
import javax.security.auth.x500.X500Principal;
import org.jspecify.annotations.Nullable;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.web.access.AccessDeniedHandler;
import org.springframework.security.web.util.matcher.RequestMatcher;
import org.springframework.web.filter.OncePerRequestFilter;

/** On a route kept for one client, lets a request on only with that client's certificate. */
final class ClientCertificateFilter extends OncePerRequestFilter {

  private final Map<RequestMatcher, X500Principal> clients = new LinkedHashMap<>();
  private final AccessDeniedHandler denied;

  ClientCertificateFilter(Map<String, String> routes, AccessDeniedHandler denied) {
    routes.forEach(
        (route, subject) ->
            clients.put(SecurityAutoConfiguration.route(route), new X500Principal(subject)));
    this.denied = denied;
  }

  @Override
  protected boolean shouldNotFilter(HttpServletRequest request) {
    return client(request) == null;
  }

  @Override
  protected void doFilterInternal(
      HttpServletRequest request, HttpServletResponse response, FilterChain chain)
      throws IOException, ServletException {
    if (request.getAttribute(SecurityConstants.CLIENT_CERTIFICATES_ATTRIBUTE)
            instanceof X509Certificate[] certificates
        && certificates.length > 0
        && certificates[0].getSubjectX500Principal().equals(client(request))) {
      chain.doFilter(request, response);
      return;
    }
    denied.handle(request, response, new AccessDeniedException(SecurityConstants.NOT_THE_CLIENT));
  }

  private @Nullable X500Principal client(HttpServletRequest request) {
    return clients.entrySet().stream()
        .filter(entry -> entry.getKey().matches(request))
        .map(Map.Entry::getValue)
        .findFirst()
        .orElse(null);
  }
}
