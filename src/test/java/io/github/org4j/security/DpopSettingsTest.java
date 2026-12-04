package io.github.org4j.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.List;
import org.junit.jupiter.api.Test;

class DpopSettingsTest {

  @Test
  void proofRoutesOrRequiredDpopNeedThePublicUrl() {
    assertThatThrownBy(() -> new SecurityProperties.Dpop(List.of("POST /codes"), false, null))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("org4j.security.dpop.public-url");
    assertThatThrownBy(() -> new SecurityProperties.Dpop(List.of(), true, null))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("org4j.security.dpop.public-url");
  }

  @Test
  void thePublicUrlIsAnAbsoluteAddressWithoutAPath() {
    assertThatThrownBy(() -> new SecurityProperties.Dpop(List.of(), true, "api.example.test"))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(
            () -> new SecurityProperties.Dpop(List.of(), true, "https://api.example.test/v1"))
        .isInstanceOf(IllegalArgumentException.class);
    assertThat(
            new SecurityProperties.Dpop(List.of(), true, "https://api.example.test/").publicUrl())
        .isEqualTo("https://api.example.test");
  }

  @Test
  void withoutDpopNothingIsNeeded() {
    assertThat(new SecurityProperties.Dpop(List.of(), false, null).enabled()).isFalse();
  }

  @Test
  void dpopWithoutValkeyStopsStartup() {
    assertThatThrownBy(
            () ->
                DpopProofs.create(
                    new SecurityProperties.Dpop(List.of(), true, "https://api.example.test"), null))
        .isInstanceOf(IllegalStateException.class)
        .hasMessageContaining("Valkey");
  }
}
