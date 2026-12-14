package com.enterprise.siem.threatintel;

import com.maxmind.db.CHMCache;
import com.maxmind.db.Reader;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.net.InetAddress;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.FileTime;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.Optional;

/**
 * IP geolocation from a MaxMind GeoLite2 City database (Phase 5 geo map). The database is optional:
 * without it every public IP is reported as {@code UNAVAILABLE}, and the map says so.
 *
 * <ul>
 *   <li>The file is memory-mapped, not read onto the heap (GeoLite2 City is ~60 MB; the heap is a
 *       fraction of a 448 MB container). Mapped pages are file cache the kernel can reclaim.</li>
 *   <li>The file's modification time is checked at most once a minute and the reader swapped when it
 *       changes, so the weekly refresh needs no restart.</li>
 *   <li>Private, loopback, link-local and CGNAT addresses are never looked up: they have no location.</li>
 * </ul>
 */
@Component
public class GeoLocator implements AutoCloseable {
    public static final String ATTRIBUTION = "This product includes GeoLite2 data created by MaxMind, available from https://www.maxmind.com.";
    private static final Logger log = LoggerFactory.getLogger(GeoLocator.class);
    private static final Duration RECHECK = Duration.ofMinutes(1);

    private final Path path;
    private final Clock clock;
    private volatile Reader reader;
    private volatile FileTime loadedMtime;
    private volatile Instant lastCheck = Instant.EPOCH;

    @org.springframework.beans.factory.annotation.Autowired
    public GeoLocator(@Value("${siem.geoip.database:/data/geoip/GeoLite2-City.mmdb}") Path path) {
        this(path, Clock.systemUTC());
    }

    GeoLocator(Path path, Clock clock) {
        this.path = path;
        this.clock = clock;
        refreshIfChanged(true);
    }

    public enum Status { LOCATED, NOT_FOUND, INTERNAL, UNAVAILABLE, INVALID }

    public record Location(String ip, Status status, String countryCode, String country, String city,
                           Double latitude, Double longitude, Integer accuracyRadiusKm) {
        static Location of(String ip, Status status) {
            return new Location(ip, status, null, null, null, null, null, null);
        }
    }

    public record DatabaseInfo(boolean available, String edition, Instant buildDate, String attribution) {
    }

    public DatabaseInfo info() {
        Reader current = current();
        if (current == null) {
            return new DatabaseInfo(false, null, null, null);
        }
        var metadata = current.getMetadata();
        return new DatabaseInfo(true, metadata.databaseType(), metadata.buildTime(), ATTRIBUTION);
    }

    public Location locate(String ip) {
        Optional<InetAddress> address = parse(ip);
        if (address.isEmpty()) {
            return Location.of(ip, Status.INVALID);
        }
        if (isInternal(address.get())) {
            return Location.of(ip, Status.INTERNAL);
        }
        Reader current = current();
        if (current == null) {
            return Location.of(ip, Status.UNAVAILABLE);
        }
        try {
            @SuppressWarnings("unchecked")
            Map<String, Object> record = current.get(address.get(), Map.class);
            Map<String, Object> location = map(record, "location");
            if (record == null || location.get("latitude") == null) {
                return Location.of(ip, Status.NOT_FOUND);
            }
            Map<String, Object> country = map(record, "country");
            return new Location(ip, Status.LOCATED, (String) country.get("iso_code"), english(country),
                    english(map(record, "city")), number(location.get("latitude")), number(location.get("longitude")),
                    location.get("accuracy_radius") instanceof Number n ? n.intValue() : null);
        } catch (IOException | RuntimeException e) {
            log.warn("GeoIP lookup failed for {}: {}", ip, e.toString());
            return Location.of(ip, Status.NOT_FOUND);
        }
    }

    private Reader current() {
        if (Duration.between(lastCheck, clock.instant()).compareTo(RECHECK) >= 0) {
            refreshIfChanged(false);
        }
        return reader;
    }

    private synchronized void refreshIfChanged(boolean startup) {
        lastCheck = clock.instant();
        try {
            if (!Files.isRegularFile(path)) {
                if (reader != null || startup) {
                    log.info("GeoIP database not found at {}: the geo map will show locations as unknown "
                            + "(see docs/operations.md, \"Geo map\")", path);
                }
                swap(null, null);
                return;
            }
            FileTime mtime = Files.getLastModifiedTime(path);
            if (mtime.equals(loadedMtime) && reader != null) {
                return;
            }
            Reader fresh = new Reader(path.toFile(), Reader.FileMode.MEMORY_MAPPED, new CHMCache());
            swap(fresh, mtime);
            log.info("Loaded GeoIP database {} built {}", fresh.getMetadata().databaseType(),
                    fresh.getMetadata().buildTime());
        } catch (IOException | RuntimeException e) {
            log.warn("Could not load the GeoIP database at {}: {}", path, e.toString());
        }
    }

    private void swap(Reader fresh, FileTime mtime) {
        Reader old = reader;
        reader = fresh;
        loadedMtime = mtime;
        // A lookup that already holds the old reader may still be running; closing only unmaps after GC
        // for memory-mapped readers, so this is safe, and it releases the file promptly otherwise.
        if (old != null && old != fresh) {
            try {
                old.close();
            } catch (IOException ignored) {
                // nothing to do
            }
        }
    }

    @Override
    public void close() {
        swap(null, null);
    }

    /** Literal IPs only: never resolves a hostname. */
    static Optional<InetAddress> parse(String ip) {
        if (ip == null || ip.length() > 45 || !ip.matches("[0-9A-Fa-f:.]+") || !ip.matches(".*[.:].*")) {
            return Optional.empty();
        }
        try {
            return Optional.of(InetAddress.getByName(ip));
        } catch (IOException e) {
            return Optional.empty();
        }
    }

    static boolean isInternal(InetAddress address) {
        if (address.isLoopbackAddress() || address.isSiteLocalAddress() || address.isLinkLocalAddress()
                || address.isAnyLocalAddress() || address.isMulticastAddress()) {
            return true;
        }
        byte[] b = address.getAddress();
        if (b.length == 4) {
            return (b[0] & 0xff) == 100 && (b[1] & 0xc0) == 64; // 100.64.0.0/10, carrier-grade NAT
        }
        return (b[0] & 0xfe) == 0xfc; // fc00::/7, unique local
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> map(Map<String, Object> record, String key) {
        Object value = record == null ? null : record.get(key);
        return value instanceof Map<?, ?> m ? (Map<String, Object>) m : Map.of();
    }

    private static String english(Map<String, Object> named) {
        return map(named, "names").get("en") instanceof String s ? s : null;
    }

    private static Double number(Object value) {
        return value instanceof Number n ? n.doubleValue() : null;
    }
}
