package com.enterprise.siem.ingestion;

import com.enterprise.siem.common.model.EventSeverity;
import com.enterprise.siem.common.model.SecurityEvent;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.autoconfigure.ImportAutoConfiguration;
import org.springframework.boot.jackson.autoconfigure.JacksonAutoConfiguration;
import org.springframework.boot.jdbc.test.autoconfigure.AutoConfigureTestDatabase;
import org.springframework.boot.jdbc.test.autoconfigure.JdbcTest;
import org.springframework.context.annotation.Import;

import java.time.Duration;
import java.time.Instant;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

@JdbcTest
@AutoConfigureTestDatabase(replace = AutoConfigureTestDatabase.Replace.NONE)
@Import({EventRepository.class, UebaService.class})
@ImportAutoConfiguration(JacksonAutoConfiguration.class)
class UebaServiceTest {
    /** Its own years, away from other tests' data. */
    private static final Instant NOW = Instant.parse("2098-03-31T00:00:00Z");
    private static final Duration WINDOW = Duration.ofHours(24);
    private static final Duration BASELINE = Duration.ofDays(30);

    @Autowired
    private EventRepository events;

    @Autowired
    private UebaService ueba;

    private int seq;

    @BeforeEach
    void history() {
        // 30 days of office-hours work for both users: 10 events a day, 09:00-13:30 UTC, one IP, one host.
        for (int day = 31; day >= 2; day--) { // the 30 days before the window
            Instant midnight = NOW.minus(Duration.ofDays(day));
            for (int i = 0; i < 10; i++) {
                Instant at = midnight.plus(Duration.ofMinutes(9 * 60 + 30L * i));
                for (String user : List.of("steady", "odd")) {
                    add(user, at, i % 2 == 0 ? "LOGIN_SUCCESS" : "FILE_ACCESS", "10.0.0.1", "ws-1");
                }
            }
        }
        // The window (the last 24 h): steady does the same as always ...
        Instant today = NOW.minus(WINDOW);
        for (int i = 0; i < 10; i++) {
            add("steady", today.plus(Duration.ofMinutes(9 * 60 + 30L * i)), "FILE_ACCESS", "10.0.0.1", "ws-1");
        }
        // ... odd shows up at 03:00 from a new IP and fails to log in 12 times, then succeeds.
        for (int i = 0; i < 12; i++) {
            add("odd", today.plus(Duration.ofMinutes(3 * 60 + i)), "LOGIN_FAILURE", "203.0.113.9", "ws-1");
        }
        add("odd", today.plus(Duration.ofMinutes(3 * 60 + 15)), "LOGIN_SUCCESS", "203.0.113.9", "ws-1");
        // newbie has no history at all.
        add("newbie", today.plus(Duration.ofHours(2)), "LOGIN_SUCCESS", "198.51.100.4", "ws-9");
    }

    private void add(String user, Instant at, String type, String ip, String host) {
        events.insert(new SecurityEvent("ueba-" + (seq++), at, type, EventSeverity.INFO, "AUTH", ip, host, null, null, user, null));
    }

    @Test
    void ranksTheUnusualUserFirstAndExplainsEveryPoint() {
        var ranking = ueba.rank(NOW, WINDOW, BASELINE);

        assertThat(ranking.users()).extracting(UebaService.UserRisk::user).containsExactly("odd", "steady", "newbie");
        var odd = ranking.users().getFirst();
        assertThat(odd.findings()).extracting(UebaService.Finding::check).containsExactlyInAnyOrder(
                UebaService.Check.NEW_SOURCE_IP, UebaService.Check.NEW_EVENT_TYPE, UebaService.Check.RARE_HOURS,
                UebaService.Check.FAILURE_SPIKE);
        assertThat(odd.score()).as("score is the sum of the findings' weights")
                .isEqualTo(odd.findings().stream().mapToInt(UebaService.Finding::weight).sum()).isEqualTo(85);
        assertThat(odd.findings()).filteredOn(f -> f.check() == UebaService.Check.NEW_SOURCE_IP).singleElement()
                .satisfies(f -> assertThat(f.summary()).contains("203.0.113.9").contains("none in the previous 30 days"));
        assertThat(odd.findings()).filteredOn(f -> f.check() == UebaService.Check.RARE_HOURS).singleElement()
                .satisfies(f -> assertThat(f.summary()).startsWith("13 events at [03:00]"));
        // 12 failures against a history with none: floor of 1 for the spread, z = 12.
        assertThat(odd.findings()).filteredOn(f -> f.check() == UebaService.Check.FAILURE_SPIKE).singleElement()
                .satisfies(f -> assertThat(f.evidence()).containsEntry("z", 12.0).containsEntry("baselineMean", 0.0));
        // 13 events against a regular 10 a day is within chance (z = 0.9), so no volume spike.
        assertThat(odd.findings()).extracting(UebaService.Finding::check).doesNotContain(UebaService.Check.VOLUME_SPIKE);
    }

    @Test
    void normalBehaviourScoresZeroAndNewUsersAreNotFlaggedForBeingNew() {
        var ranking = ueba.rank(NOW, WINDOW, BASELINE);
        var steady = ranking.users().stream().filter(u -> u.user().equals("steady")).findFirst().orElseThrow();
        assertThat(steady.score()).isZero();
        assertThat(steady.findings()).isEmpty();
        assertThat(steady.baselineActiveDays()).isEqualTo(30);

        var newbie = ranking.users().stream().filter(u -> u.user().equals("newbie")).findFirst().orElseThrow();
        assertThat(newbie.score()).isZero();
        assertThat(newbie.findings()).extracting(UebaService.Finding::check).containsExactly(UebaService.Check.NO_BASELINE);
    }

    @Test
    void volumeSpikeFiresOnABurst() {
        Instant today = NOW.minus(WINDOW);
        for (int i = 0; i < 60; i++) {
            add("steady", today.plus(Duration.ofMinutes(10 * 60 + i)), "FILE_ACCESS", "10.0.0.1", "ws-1");
        }
        var steady = ueba.profile("steady", NOW, WINDOW, BASELINE).risk();
        // 70 events against 10 ± 0 per day: spread floor max(1, √10) = 3.16, z = 60 / 3.16 = 19.0.
        assertThat(steady.findings()).extracting(UebaService.Finding::check).containsExactly(UebaService.Check.VOLUME_SPIKE);
        assertThat(steady.findings().getFirst().evidence()).containsEntry("z", 19.0);
    }

    @Test
    void profileCarriesTheHourHistogramsForTheCharts() {
        var profile = ueba.profile("odd", NOW, WINDOW, BASELINE);
        assertThat(profile.windowByHour()[3]).isEqualTo(13);
        assertThat(profile.baselineByHour()[9]).isEqualTo(60); // 09:00 and 09:30, 30 days
        assertThat(profile.baselineByHour()[3]).isZero();
        assertThat(java.util.Arrays.stream(profile.baselineByHour()).sum()).isEqualTo(300);
    }

    @Test
    void newIpsOnlyCountForUsersWhoseHistoryWasStable() {
        // roamer used 8 different IPs over the baseline (VPN / DHCP), then a 9th: not worth flagging.
        for (int day = 31; day >= 2; day--) {
            for (int i = 0; i < 10; i++) {
                add("roamer", NOW.minus(Duration.ofDays(day)).plus(Duration.ofMinutes(9 * 60 + 30L * i)), "FILE_ACCESS",
                        "10.9.0." + (day % 8), "ws-r");
            }
        }
        add("roamer", NOW.minus(WINDOW).plus(Duration.ofHours(10)), "FILE_ACCESS", "10.9.0.99", "ws-r");
        var roamer = ueba.profile("roamer", NOW, WINDOW, BASELINE).risk();
        assertThat(roamer.findings()).isEmpty();

        var odd = ueba.profile("odd", NOW, WINDOW, BASELINE).risk();
        assertThat(odd.findings()).filteredOn(f -> f.check() == UebaService.Check.NEW_SOURCE_IP).singleElement()
                .satisfies(f -> {
                    assertThat(f.summary()).contains("this user used only 1 source IP in that time");
                    assertThat(f.evidence()).containsEntry("baselineDistinct", 1L);
                });
    }

    @Test
    void cachedRankingIsReusedWithinItsLifetime() {
        var first = ueba.cachedRank(WINDOW, BASELINE);
        assertThat(ueba.cachedRank(WINDOW, BASELINE)).isSameAs(first);
        assertThat(ueba.cachedRank(Duration.ofHours(48), BASELINE)).isNotSameAs(first);
    }
}
