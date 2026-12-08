package io.github.org4j.security;

import io.github.org4j.valkey.ValkeyKeys;
import io.github.org4j.valkey.ValkeyScript;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.List;
import java.util.concurrent.Callable;
import org.jspecify.annotations.Nullable;
import org.springframework.cache.Cache;
import org.springframework.cache.support.SimpleValueWrapper;

/**
 * The DPoP proofs already taken, in Valkey: Spring's replay check asks {@link #putIfAbsent}, which
 * is one {@code SET NX}, so a proof works once across every copy of the app. Nothing else is read.
 */
final class ReplayCache implements Cache {

  private static final ValkeyScript<Long> TAKE =
      ValkeyScript.of(SecurityConstants.DPOP_TAKE_SCRIPT, Long.class);

  private final ValkeyKeys valkey;

  ReplayCache(ValkeyKeys valkey) {
    this.valkey = valkey;
  }

  @Override
  public @Nullable ValueWrapper putIfAbsent(Object key, @Nullable Object value) {
    Long taken =
        valkey.execute(
            TAKE,
            List.of(valkey.key(SecurityConstants.DPOP_REPLAY_KIND, hash(key.toString()))),
            String.valueOf(SecurityConstants.DPOP_REPLAY_TTL.toMillis()));
    return taken == 1L ? null : new SimpleValueWrapper(value);
  }

  @Override
  public void put(Object key, @Nullable Object value) {
    putIfAbsent(key, value);
  }

  @Override
  public String getName() {
    return SecurityConstants.DPOP_REPLAY_KIND;
  }

  @Override
  public Object getNativeCache() {
    return valkey;
  }

  @Override
  public @Nullable ValueWrapper get(Object key) {
    return null;
  }

  @Override
  public <T> @Nullable T get(Object key, @Nullable Class<T> type) {
    return null;
  }

  @Override
  public <T> T get(Object key, Callable<T> valueLoader) {
    throw new UnsupportedOperationException();
  }

  @Override
  public void evict(Object key) {}

  @Override
  public void clear() {}

  // The key comes from the client: hashed, it has a fixed length.
  private static String hash(String key) {
    try {
      MessageDigest digest = MessageDigest.getInstance(SecurityConstants.DPOP_HASH);
      return HexFormat.of().formatHex(digest.digest(key.getBytes(StandardCharsets.UTF_8)));
    } catch (GeneralSecurityException e) {
      throw new IllegalStateException(e);
    }
  }
}
