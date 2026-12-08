package io.github.org4j.security;

import static com.github.tomakehurst.wiremock.client.WireMock.aResponse;
import static com.github.tomakehurst.wiremock.client.WireMock.get;
import static com.github.tomakehurst.wiremock.client.WireMock.getRequestedFor;
import static com.github.tomakehurst.wiremock.client.WireMock.urlEqualTo;
import static com.github.tomakehurst.wiremock.core.WireMockConfiguration.wireMockConfig;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.github.tomakehurst.wiremock.junit5.WireMockExtension;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.ServerSocket;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.ResourceBundle;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.WebApplicationType;
import org.springframework.boot.autoconfigure.EnableAutoConfiguration;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.ParameterizedTypeReference;
import org.springframework.http.MediaType;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.client.HttpClientErrorException;
import org.springframework.web.client.RestClient;
import org.springframework.web.service.annotation.GetExchange;
import org.springframework.web.service.registry.ImportHttpServices;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.wait.strategy.Wait;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.utility.MountableFile;

@SpringBootTest(
    classes = ServiceTokensIT.App.class,
    webEnvironment = SpringBootTest.WebEnvironment.DEFINED_PORT,
    properties = {
      "spring.security.oauth2.resourceserver.jwt.audiences=demo-api",
      "org4j.security.roles[/adapter/**]=ADAPTER_CLIENT",
      "spring.security.oauth2.client.registration.app.client-id=demo-app",
      "spring.security.oauth2.client.registration.app.client-secret=app-secret",
      "spring.security.oauth2.client.registration.stranger.client-id=stranger",
      "spring.security.oauth2.client.registration.stranger.client-secret=stranger-secret",
      "org4j.security.service-tokens.groups.adapter=app",
      "org4j.security.service-tokens.groups.stranger=stranger",
      "org4j.security.service-tokens.groups.flaky=app"
    })
@Testcontainers
class ServiceTokensIT {

  private static final ParameterizedTypeReference<Map<String, Object>> JSON =
      new ParameterizedTypeReference<>() {};
  private static final int PORT = freePort();

  @Container
  static final GenericContainer<?> KEYCLOAK =
      new GenericContainer<>(ResourceBundle.getBundle("images").getString("keycloak"))
          .withCommand("start-dev", "--import-realm")
          .withEnv("KC_BOOTSTRAP_ADMIN_USERNAME", "admin")
          .withEnv("KC_BOOTSTRAP_ADMIN_PASSWORD", "test")
          .withCopyFileToContainer(
              MountableFile.forClasspathResource("demo-realm.json"),
              "/opt/keycloak/data/import/demo-realm.json")
          .withExposedPorts(8080)
          .waitingFor(
              Wait.forHttp("/realms/demo").forPort(8080).withStartupTimeout(Duration.ofMinutes(3)));

  @RegisterExtension
  static final WireMockExtension FLAKY =
      WireMockExtension.newInstance().options(wireMockConfig().dynamicPort()).build();

  @DynamicPropertySource
  static void services(DynamicPropertyRegistry registry) {
    registry.add("server.port", () -> PORT);
    registry.add("spring.security.oauth2.resourceserver.jwt.issuer-uri", () -> realm());
    for (String registration : List.of("app", "stranger")) {
      String prefix = "spring.security.oauth2.client.registration." + registration;
      registry.add(prefix + ".authorization-grant-type", () -> "client_credentials");
      registry.add(prefix + ".provider", () -> "keycloak");
    }
    registry.add(
        "spring.security.oauth2.client.provider.keycloak.token-uri", ServiceTokensIT::tokenUri);
    registry.add("spring.http.serviceclient.adapter.base-url", () -> "http://localhost:" + PORT);
    registry.add("spring.http.serviceclient.stranger.base-url", () -> "http://localhost:" + PORT);
    registry.add("spring.http.serviceclient.flaky.base-url", FLAKY::baseUrl);
  }

  interface AdapterClient {
    @GetExchange("/adapter/ping")
    String ping();
  }

  interface StrangerClient {
    @GetExchange("/adapter/ping")
    String ping();
  }

  interface FlakyClient {
    @GetExchange("/adapter/ping")
    String ping();
  }

  @Configuration(proxyBeanMethods = false)
  @EnableAutoConfiguration
  @ImportHttpServices(group = "adapter", types = AdapterClient.class)
  @ImportHttpServices(group = "stranger", types = StrangerClient.class)
  @ImportHttpServices(group = "flaky", types = FlakyClient.class)
  static class App {
    @RestController
    static class Adapter {
      @GetMapping("/adapter/ping")
      String ping() {
        return "pong";
      }
    }
  }

  @Configuration(proxyBeanMethods = false)
  @EnableAutoConfiguration
  @ImportHttpServices(group = "adapter", types = AdapterClient.class)
  static class Caller {}

  @Autowired AdapterClient adapter;
  @Autowired StrangerClient stranger;
  @Autowired FlakyClient flaky;

  @Test
  void aGroupCallsWithItsServiceToken() {
    assertThat(adapter.ping()).isEqualTo("pong");
  }

  @Test
  void theCalleeChecksTheRole() {
    assertThatThrownBy(stranger::ping).isInstanceOf(HttpClientErrorException.Forbidden.class);
  }

  @Test
  void aRefusedTokenIsDroppedAndTheCallTriedOnceMore() {
    FLAKY.stubFor(get(urlEqualTo("/adapter/ping")).willReturn(aResponse().withStatus(401)));
    assertThatThrownBy(flaky::ping).isInstanceOf(HttpClientErrorException.Unauthorized.class);
    List<String> tokens =
        FLAKY.findAll(getRequestedFor(urlEqualTo("/adapter/ping"))).stream()
            .map(request -> request.getHeader("Authorization"))
            .toList();
    assertThat(tokens).hasSize(2).allMatch(header -> header.startsWith("Bearer "));
    assertThat(tokens.get(1)).as("the retry carries a new token").isNotEqualTo(tokens.get(0));
  }

  @Test
  void aRotatedSecretWorksOnceThePropertyHasIt() {
    String rotated = rotateSecret("rotating");
    assertThatThrownBy(() -> ping("rotating-secret")).isNotNull();
    assertThat(ping(rotated)).isEqualTo("pong");
  }

  private static String ping(String secret) {
    String prefix = "spring.security.oauth2.client.registration.rotating.";
    try (ConfigurableApplicationContext context =
        new SpringApplicationBuilder(Caller.class)
            .web(WebApplicationType.NONE)
            .properties(
                prefix + "client-id=rotating",
                prefix + "client-secret=" + secret,
                prefix + "authorization-grant-type=client_credentials",
                prefix + "provider=keycloak",
                "spring.security.oauth2.client.provider.keycloak.token-uri=" + tokenUri(),
                "org4j.security.service-tokens.groups.adapter=rotating",
                "spring.http.serviceclient.adapter.base-url=http://localhost:" + PORT)
            .run()) {
      return context.getBean(AdapterClient.class).ping();
    }
  }

  private static String rotateSecret(String clientId) {
    LinkedMultiValueMap<String, String> form = new LinkedMultiValueMap<String, String>();
    form.add("grant_type", "password");
    form.add("client_id", "admin-cli");
    form.add("username", "admin");
    form.add("password", "test");
    String admin =
        (String)
            RestClient.create()
                .post()
                .uri(keycloak() + "/realms/master/protocol/openid-connect/token")
                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                .body(form)
                .retrieve()
                .body(JSON)
                .get("access_token");
    RestClient api =
        RestClient.builder()
            .baseUrl(keycloak() + "/admin/realms/demo")
            .defaultHeader("Authorization", "Bearer " + admin)
            .build();
    Object id =
        api.get()
            .uri("/clients?clientId={id}", clientId)
            .retrieve()
            .body(new ParameterizedTypeReference<List<Map<String, Object>>>() {})
            .getFirst()
            .get("id");
    return (String)
        api.post().uri("/clients/{id}/client-secret", id).retrieve().body(JSON).get("value");
  }

  private static String keycloak() {
    return "http://" + KEYCLOAK.getHost() + ":" + KEYCLOAK.getMappedPort(8080);
  }

  private static String realm() {
    return keycloak() + "/realms/demo";
  }

  private static String tokenUri() {
    return realm() + "/protocol/openid-connect/token";
  }

  private static int freePort() {
    try (ServerSocket socket = new ServerSocket(0)) {
      return socket.getLocalPort();
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
  }
}
