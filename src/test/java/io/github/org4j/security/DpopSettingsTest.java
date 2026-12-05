package io.github.org4j.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.List;
import org.junit.jupiter.api.Test;

class DpopSettingsTest {

  @Test
  void proofRoutesOrRequiredDpopNeedThePublicUrl() {
    assertThatThrownBy(
            () -> new SecurityProperties.Dpop(List.of("POST /codes"), false, null, List.of()))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("org4j.security.dpop.public-url");
    assertThatThrownBy(() -> new SecurityProperties.Dpop(List.of(), true, null, List.of()))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("org4j.security.dpop.public-url");
  }

  @Test
  void thePublicUrlIsAnAbsoluteAddressWithoutAPath() {
    assertThatThrownBy(
            () -> new SecurityProperties.Dpop(List.of(), true, "api.example.test", List.of()))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(
            () ->
                new SecurityProperties.Dpop(
                    List.of(), true, "https://api.example.test/v1", List.of()))
        .isInstanceOf(IllegalArgumentException.class);
    assertThat(
            new SecurityProperties.Dpop(List.of(), true, "https://api.example.test/", List.of())
                .publicUrl())
        .isEqualTo("https://api.example.test");
  }

  @Test
  void bearerRoutesNeedDpopRequired() {
    assertThatThrownBy(
            () ->
                new SecurityProperties.Dpop(
                    List.of("POST /codes"),
                    false,
                    "https://api.example.test",
                    List.of("/staff/**")))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("org4j.security.dpop.required");
  }

  @Test
  void withoutDpopNothingIsNeeded() {
    assertThat(new SecurityProperties.Dpop(List.of(), false, null, List.of()).enabled()).isFalse();
  }

  @Test
  void dpopWithoutValkeyStopsStartup() {
    assertThatThrownBy(
            () ->
                DpopProofs.create(
                    new SecurityProperties.Dpop(
                        List.of(), true, "https://api.example.test", List.of()),
                    null))
        .isInstanceOf(IllegalStateException.class)
        .hasMessageContaining("Valkey");
  }
}
