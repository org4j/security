package io.github.org4j.security;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.org4j.valkey.ValkeyKeys;
import java.util.ResourceBundle;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.springframework.data.redis.connection.RedisStandaloneConfiguration;
import org.springframework.data.redis.connection.lettuce.LettuceConnectionFactory;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

@Testcontainers
class ReplayCacheIT {

  @Container
  static final GenericContainer<?> VALKEY =
      new GenericContainer<>(ResourceBundle.getBundle("images").getString("valkey"))
          .withExposedPorts(6379);

  static LettuceConnectionFactory connections;
  static StringRedisTemplate redis;
  static ReplayCache replays;

  @BeforeAll
  static void connect() {
    connections =
        new LettuceConnectionFactory(
            new RedisStandaloneConfiguration(VALKEY.getHost(), VALKEY.getMappedPort(6379)));
    connections.afterPropertiesSet();
    connections.start();
    redis = new StringRedisTemplate(connections);
    redis.afterPropertiesSet();
    replays = new ReplayCache(new ValkeyKeys(redis, "security-it"));
  }

  @AfterAll
  static void disconnect() {
    connections.destroy();
  }

  @Test
  void aProofIsTakenOnce() {
    assertThat(replays.putIfAbsent("jti-1", "seen")).isNull();
    assertThat(replays.putIfAbsent("jti-1", "seen")).isNotNull();
    assertThat(replays.putIfAbsent("jti-2", "seen")).isNull();
  }

  @Test
  void aProofIsTakenOnceEvenUnderConcurrentRequests() throws Exception {
    AtomicInteger taken = new AtomicInteger();
    try (ExecutorService pool = Executors.newVirtualThreadPerTaskExecutor()) {
      CountDownLatch start = new CountDownLatch(1);
      for (int i = 0; i < 20; i++) {
        pool.submit(
            () -> {
              start.await();
              if (replays.putIfAbsent("jti-race", "seen") == null) {
                taken.incrementAndGet();
              }
              return null;
            });
      }
      start.countDown();
    }
    assertThat(taken).hasValue(1);
  }

  @Test
  void aTakenProofIsForgottenAfterItCouldNoLongerBeUsed() {
    replays.putIfAbsent("jti-ttl", "seen");
    String key = redis.keys("security-it:dpop-proof:*").iterator().next();
    assertThat(redis.getExpire(key, java.util.concurrent.TimeUnit.SECONDS))
        .isPositive()
        .isLessThanOrEqualTo(SecurityConstants.DPOP_REPLAY_TTL.toSeconds());
  }

  @Test
  void theClientsJtiIsNotStoredAsGiven() {
    replays.putIfAbsent("jti-plain", "seen");
    assertThat(redis.keys("*jti-plain*")).isEmpty();
  }
}
