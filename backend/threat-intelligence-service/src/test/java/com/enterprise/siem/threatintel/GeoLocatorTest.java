package com.enterprise.siem.threatintel;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.FileTime;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;

import static org.assertj.core.api.Assertions.assertThat;

class GeoLocatorTest {
    private static Path testDatabase() throws Exception {
        return Path.of(GeoLocatorTest.class.getResource("/geoip/GeoIP2-City-Test.mmdb").toURI());
    }

    @Test
    void locatesPublicIpsFromTheDatabase() throws Exception {
        try (GeoLocator geo = new GeoLocator(testDatabase())) {
            var london = geo.locate("81.2.69.142");
            assertThat(london.status()).isEqualTo(GeoLocator.Status.LOCATED);
            assertThat(london.countryCode()).isEqualTo("GB");
            assertThat(london.country()).isEqualTo("United Kingdom");
            assertThat(london.city()).isEqualTo("London");
            assertThat(london.latitude()).isEqualTo(51.5142);
            assertThat(london.longitude()).isEqualTo(-0.0931);
            assertThat(london.accuracyRadiusKm()).isEqualTo(10);

            assertThat(geo.locate("214.1.1.1").status()).as("in the database without a location").isEqualTo(GeoLocator.Status.NOT_FOUND);
            assertThat(geo.locate("1.1.1.1").status()).as("not in the database").isEqualTo(GeoLocator.Status.NOT_FOUND);
            assertThat(geo.info().available()).isTrue();
            assertThat(geo.info().edition()).isEqualTo("GeoIP2-City");
        }
    }

    @Test
    void internalAndInvalidAddressesAreNeverLookedUp() throws Exception {
        try (GeoLocator geo = new GeoLocator(testDatabase())) {
            for (String ip : new String[]{"10.1.2.3", "172.16.0.1", "192.168.1.1", "127.0.0.1", "169.254.1.1", "100.64.1.1", "fd00::1", "fe80::1", "::1"}) {
                assertThat(geo.locate(ip).status()).as(ip).isEqualTo(GeoLocator.Status.INTERNAL);
            }
            assertThat(geo.locate("100.128.0.1").status()).as("just outside CGNAT").isNotEqualTo(GeoLocator.Status.INTERNAL);
            for (String bad : new String[]{"example.com", "localhost", "1234", "", "1.2.3.4; rm"}) {
                assertThat(geo.locate(bad).status()).as(bad).isEqualTo(GeoLocator.Status.INVALID);
            }
        }
    }

    @Test
    void withoutADatabasePublicIpsAreUnavailableAndItIsPickedUpLater(@TempDir Path dir) throws Exception {
        Path target = dir.resolve("GeoLite2-City.mmdb");
        MutableClock clock = new MutableClock(Instant.parse("2026-12-13T00:00:00Z"));
        try (GeoLocator geo = new GeoLocator(target, clock)) {
            assertThat(geo.info().available()).isFalse();
            assertThat(geo.locate("81.2.69.142").status()).isEqualTo(GeoLocator.Status.UNAVAILABLE);
            assertThat(geo.locate("10.0.0.1").status()).isEqualTo(GeoLocator.Status.INTERNAL);

            Files.copy(testDatabase(), target);
            assertThat(geo.locate("81.2.69.142").status()).as("rechecked at most once a minute").isEqualTo(GeoLocator.Status.UNAVAILABLE);
            clock.now = clock.now.plusSeconds(61);
            assertThat(geo.locate("81.2.69.142").status()).isEqualTo(GeoLocator.Status.LOCATED);

            Files.delete(target);
            clock.now = clock.now.plusSeconds(61);
            assertThat(geo.locate("81.2.69.142").status()).as("removed database").isEqualTo(GeoLocator.Status.UNAVAILABLE);

            Files.copy(testDatabase(), target);
            Files.setLastModifiedTime(target, FileTime.from(clock.now));
            clock.now = clock.now.plusSeconds(61);
            assertThat(geo.locate("81.2.69.142").status()).as("restored database").isEqualTo(GeoLocator.Status.LOCATED);
        }
    }

    @Test
    void aCorruptFileIsReportedAsUnavailableNotAnError(@TempDir Path dir) throws Exception {
        Path target = dir.resolve("GeoLite2-City.mmdb");
        Files.writeString(target, "not a database");
        try (GeoLocator geo = new GeoLocator(target)) {
            assertThat(geo.info().available()).isFalse();
            assertThat(geo.locate("81.2.69.142").status()).isEqualTo(GeoLocator.Status.UNAVAILABLE);
        }
    }

    private static final class MutableClock extends Clock {
        Instant now;

        MutableClock(Instant now) {
            this.now = now;
        }

        @Override
        public java.time.ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(java.time.ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return now;
        }
    }
}
