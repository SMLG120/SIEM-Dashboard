import { alert, expect, mockApi, signInAs, test } from "./fixtures";

test.describe("Command Overview", () => {
  test("shows persisted open-alert counts and top rules @mobile", async ({ page }) => {
    await signInAs(page, ["SECURITY_ANALYST"]);
    await mockApi(page);
    await page.goto("/");
    await expect(page.getByRole("heading", { name: "Command Overview" })).toBeVisible();
    const metrics = page.getByLabel("Security metrics");
    await expect(metrics.getByText("Critical")).toBeVisible();
    await expect(metrics.getByText("3", { exact: true })).toBeVisible();
    await expect(metrics.getByText("42", { exact: true })).toBeVisible();
  });

  test("every primary page is reachable from the navigation", async ({ page }) => {
    await signInAs(page, ["ADMIN"]);
    await mockApi(page);
    await page.goto("/");
    const nav = page.getByRole("complementary", { name: "Primary navigation" });
    for (const [link, heading] of [
      ["Live Events", "Live Events"],
      ["Alerts", "Alerts"],
      ["Incidents", "Incident Investigation"],
      ["Detection Rules", "Detection Rules"],
      ["Timeline", "Forensic Timeline"],
      ["Attack Graph", "Attack Graph"],
      ["User Behaviour", "User Behaviour"],
      ["AI Assistant", "AI Assistant"],
      ["Geo Map", "Geo Map"],
      ["ATT&CK Coverage", "ATT&CK Coverage"],
      ["Threat Intel", "Threat Intel"],
      ["Platform Health", "Platform Health"],
      ["Overview", "Command Overview"]
    ]) {
      await nav.getByRole("link", { name: link, exact: true }).click();
      await expect(page.getByRole("heading", { level: 1, name: heading })).toBeVisible();
    }
  });
});

test.describe("Alert triage", () => {
  test("drawer explains why the alert fired and links ATT&CK", async ({ page }) => {
    await signInAs(page, ["SECURITY_ANALYST"]);
    await mockApi(page);
    await page.goto("/alerts");
    await page.getByRole("row", { name: /Brute force from single source/ }).click();

    const drawer = page.getByRole("dialog", { name: "Alert details" });
    await expect(drawer.getByText("Why this alert fired")).toBeVisible();
    await expect(drawer.getByText("sourceIp=198.51.100.7")).toBeVisible();
    await expect(drawer.getByText("count = 10 >= 10 per sourceIp within 300s")).toBeVisible();
    await expect(drawer.getByRole("link", { name: /T1110.001/ })).toHaveAttribute(
      "href",
      "https://attack.mitre.org/techniques/T1110/001/"
    );
    await expect(drawer.getByText("CREATED")).toBeVisible();
  });

  test("analyst can resolve an alert", async ({ page }) => {
    await signInAs(page, ["SECURITY_ANALYST"]);
    await mockApi(page);
    await page.goto("/alerts");
    await page.getByRole("row", { name: /Brute force/ }).click();
    const resolve = page.waitForRequest((r) => r.method() === "POST" && r.url().endsWith("/api/alerts/alert-0001/resolve"));
    await page.getByRole("dialog").getByRole("button", { name: "Resolve" }).click();
    await resolve;
  });

  test("server rejections are shown, not swallowed", async ({ page }) => {
    await signInAs(page, ["SECURITY_ANALYST"]);
    await mockApi(page, {
      "POST /api/alerts/alert-0001/resolve": (route) =>
        route.fulfill({
          status: 409,
          contentType: "application/json",
          body: JSON.stringify({ detail: "Cannot move alert from RESOLVED to RESOLVED" })
        })
    });
    await page.goto("/alerts");
    await page.getByRole("row", { name: /Brute force/ }).click();
    await page.getByRole("dialog").getByRole("button", { name: "Resolve" }).click();
    await expect(page.getByText("Cannot move alert from RESOLVED to RESOLVED (HTTP 409)")).toBeVisible();
  });

  test("filters are sent to the search API", async ({ page }) => {
    await signInAs(page, ["SECURITY_ANALYST"]);
    await mockApi(page);
    await page.goto("/alerts");
    await expect(page.getByText("1 matching")).toBeVisible();
    const filtered = page.waitForRequest((r) => r.url().includes("/api/alerts/search") && r.url().includes("severity=CRITICAL"));
    await page.getByRole("group", { name: "Severity" }).getByRole("button", { name: "CRITICAL" }).click();
    await filtered;
  });

  test("pages through the queue with the server's cursor, and back", async ({ page }) => {
    await signInAs(page, ["SECURITY_ANALYST"]);
    const seen: string[] = [];
    await mockApi(page, {
      "GET /api/alerts/search": (route, url) => {
        const cursor = url.searchParams.get("cursor");
        seen.push(cursor ?? "first");
        const second = cursor === "cursor-2";
        return route.fulfill({
          contentType: "application/json",
          body: JSON.stringify({
            items: [{ ...alert, id: second ? "alert-2" : alert.id, ruleName: second ? "Second page alert" : alert.ruleName }],
            total: 10000, totalExact: false, page: 0, size: 25, nextCursor: second ? null : "cursor-2"
          })
        });
      }
    });
    await page.goto("/alerts");
    await expect(page.getByText("10,000+ matching")).toBeVisible();
    await page.getByRole("button", { name: "Next" }).click();
    await expect(page.getByRole("row", { name: /Second page alert/ })).toBeVisible();
    await expect(page.getByRole("button", { name: "Next" })).toBeDisabled();
    await page.getByRole("button", { name: "Previous" }).click();
    await expect(page.getByRole("row", { name: /Brute force/ })).toBeVisible();
    expect(seen).toContain("cursor-2");
    expect(seen.at(-1)).toBe("first");
  });

  test("viewer sees evidence but no workflow actions", async ({ page }) => {
    await signInAs(page, ["VIEWER"]);
    await mockApi(page);
    await page.goto("/alerts");
    await page.getByRole("row", { name: /Brute force/ }).click();
    const drawer = page.getByRole("dialog");
    await expect(drawer.getByText("Why this alert fired")).toBeVisible();
    await expect(drawer.getByRole("button", { name: "Resolve" })).toHaveCount(0);
    await expect(drawer.getByLabel("New note")).toHaveCount(0);
  });
});

test.describe("Detection rules", () => {
  test("shows logic, ATT&CK and false positives; sandbox test reports alerts", async ({ page }) => {
    await signInAs(page, ["SECURITY_ANALYST"]);
    await mockApi(page);
    await page.goto("/rules");
    const detail = page.getByLabel("Rule SIEM-1008");
    await expect(detail.getByText("count >= 10 per sourceIp within 300s")).toBeVisible();
    await expect(detail.getByText("A user repeatedly typing an expired password")).toBeVisible();
    await expect(detail.getByRole("button", { name: /Disable rule/ })).toHaveCount(0); // analysts can't change rules

    const request = page.waitForRequest((r) => r.url().endsWith("/api/rules/test"));
    await detail.getByRole("button", { name: "Run test" }).click();
    const body = (await request).postDataJSON() as { ruleId: string; events: unknown[] };
    expect(body.ruleId).toBe("SIEM-1008");
    expect(body.events).toHaveLength(1);
    await expect(detail.getByText("would fire")).toContainText("1 alert would fire");
  });

  test("invalid test input is rejected client-side", async ({ page }) => {
    await signInAs(page, ["SECURITY_ANALYST"]);
    await mockApi(page);
    await page.goto("/rules");
    await page.getByLabel("Events JSON").fill("{not json");
    await page.getByRole("button", { name: "Run test" }).click();
    await expect(page.locator(".form-error")).toBeVisible();
  });

  test("manager can disable a rule", async ({ page }) => {
    await signInAs(page, ["SOC_MANAGER"]);
    await mockApi(page, {
      "POST /api/rules/SIEM-1008/disable": (route) =>
        route.fulfill({ contentType: "application/json", body: JSON.stringify({ id: "SIEM-1008" }) })
    });
    await page.goto("/rules");
    const disable = page.waitForRequest((r) => r.method() === "POST" && r.url().endsWith("/api/rules/SIEM-1008/disable"));
    await page.getByRole("button", { name: "Disable rule" }).click();
    await disable;
  });

  test("tactic filter narrows the catalogue", async ({ page }) => {
    await signInAs(page, ["VIEWER"]);
    await mockApi(page);
    await page.goto("/rules");
    const list = page.getByRole("list", { name: "Detection rules" });
    await expect(list.getByRole("listitem")).toHaveCount(2);
    await page.getByLabel("Tactic").selectOption("Execution");
    await expect(list.getByRole("listitem")).toHaveCount(1);
    await expect(list).toContainText("SIEM-1010");
  });
});

test.describe("Threat intel", () => {
  test("labels simulated data and lists sightings @mobile", async ({ page }) => {
    await signInAs(page, ["VIEWER"]);
    await mockApi(page);
    await page.goto("/threat-intel");
    await expect(page.getByRole("note")).toContainText("No external threat feeds are connected");
    await expect(page.getByText("simulated", { exact: true })).toBeVisible();
    await expect(page.getByText("destinationIp")).toBeVisible();
    await expect(page.getByRole("form", { name: "Add indicator" })).toHaveCount(0);
  });

  test("manager adds an indicator", async ({ page }) => {
    await signInAs(page, ["SOC_MANAGER"]);
    await mockApi(page, {
      "POST /api/threat-intel/indicators": (route) =>
        route.fulfill({ status: 201, contentType: "application/json", body: JSON.stringify({ id: "ioc-2" }) })
    });
    await page.goto("/threat-intel");
    await page.getByLabel("Indicator type").selectOption("DOMAIN");
    await page.getByLabel("Indicator value").fill("bad.example.org");
    await page.getByLabel("Description").fill("phishing landing page");
    const request = page.waitForRequest((r) => r.method() === "POST" && r.url().endsWith("/api/threat-intel/indicators"));
    await page.getByRole("button", { name: "Add indicator" }).click();
    expect((await request).postDataJSON()).toEqual({
      type: "DOMAIN",
      value: "bad.example.org",
      severity: "HIGH",
      description: "phishing landing page"
    });
  });
});

test.describe("Platform health", () => {
  test("managers see the audit trail and live service status", async ({ page }) => {
    await signInAs(page, ["SOC_MANAGER"]);
    await mockApi(page);
    await page.goto("/platform");
    await expect(page.getByLabel("Service health").getByText("ready").first()).toBeVisible();
    await expect(page.getByText("3.4 ms")).toBeVisible();
    await expect(page.getByLabel("Audit trail")).toContainText("RULE_DISABLE");
  });

  test("managers can verify the audit hash chain and see where it is broken", async ({ page }) => {
    await signInAs(page, ["SOC_MANAGER"]);
    await mockApi(page, {
      "GET /api/audit/verify": (route) =>
        route.fulfill({
          json: {
            valid: false,
            verifiedAt: new Date().toISOString(),
            chainedEntries: 4,
            legacyEntries: 0,
            unchainedEntries: 0,
            unchainedEntryIds: [],
            chains: [
              {
                chainId: "siem.audit-1",
                entries: 2,
                headSeq: 4,
                valid: false,
                firstBrokenSeq: 3,
                firstBrokenEntryId: 41,
                problem: "entry content does not match its hash (edited?)"
              }
            ],
            limits: "Tamper-evident, not tamper-proof"
          }
        })
    });
    await page.goto("/platform");
    await expect(page.getByText("Tamper-evident, not tamper-proof")).toBeVisible();
    await page.getByRole("button", { name: "Verify integrity" }).click();
    const status = page.getByRole("status");
    await expect(status).toContainText("Tampering detected");
    await expect(status).toContainText("siem.audit-1");
    await expect(status).toContainText("at entry 3: entry content does not match its hash");
  });

  test("analysts do not see or request the audit trail", async ({ page }) => {
    await signInAs(page, ["SECURITY_ANALYST"]);
    let auditRequested = false;
    await mockApi(page, {
      "GET /api/audit/events": (route) => {
        auditRequested = true;
        return route.fulfill({ status: 403 });
      }
    });
    await page.goto("/platform");
    await expect(page.getByLabel("Service health")).toBeVisible();
    await expect(page.getByRole("heading", { name: "Audit trail" })).toHaveCount(0);
    expect(auditRequested).toBe(false);
  });
});

test.describe("Forensic timeline", () => {
  const events = [
    {
      id: "evt-2", timestamp: "2026-12-13T10:00:05Z", eventType: "LOGIN_FAILURE", severity: "MEDIUM",
      sourceIp: "198.51.100.7", destinationIp: "10.0.0.5", destinationPort: 22, userName: "alice", sourceHost: "edge-1"
    },
    { id: "evt-1", timestamp: "2026-12-12T23:59:00Z", eventType: "PORT_SCAN", severity: "LOW", sourceIp: "198.51.100.7" }
  ];

  test("merges events, alerts and analyst actions, newest first, and pivots", async ({ page }) => {
    await signInAs(page, ["SECURITY_ANALYST"]);
    let eventQuery: URLSearchParams | undefined;
    await mockApi(page, {
      "GET /api/events": (route, url) => {
        eventQuery = url.searchParams;
        return route.fulfill({ contentType: "application/json", body: JSON.stringify(events) });
      }
    });
    await page.goto("/alerts");
    await page.getByRole("row", { name: /Brute force from single source/ }).click();
    await page.getByRole("link", { name: "Timeline for 198.51.100.7" }).click();

    await expect(page.getByRole("heading", { level: 1, name: "Forensic Timeline" })).toBeVisible();
    await expect(page.getByLabel("Timeline", { exact: true })).toContainText("198.51.100.7");
    expect(eventQuery?.get("ip")).toBe("198.51.100.7");
    expect(eventQuery?.get("limit")).toBe("500");
    const span = Date.parse(eventQuery!.get("to")!) - Date.parse(eventQuery!.get("from")!);
    expect(span).toBe(86_400_000);

    await expect(page.getByText("Events (2)")).toBeVisible();
    await expect(page.getByText("Alerts (1)")).toBeVisible();
    await expect(page.getByText("Analyst actions (1)")).toBeVisible();
    // Grouped by UTC day, newest day first.
    const days = page.locator(".timeline-day h3");
    await expect(days).toHaveText(["2026-12-13", "2026-12-12", "2026-11-18"]); // the fixture alert is from 11-18
    await expect(page.getByLabel("Timeline 2026-12-12")).toContainText("PORT_SCAN");

    await page.getByLabel(/Analyst actions/).uncheck();
    await expect(page.getByText("sam.analyst")).toHaveCount(0);
    await expect(page.getByLabel("Value")).toHaveValue("198.51.100.7");

    // Pivot: the user on an event opens that user's timeline.
    await page.getByRole("link", { name: "alice" }).first().click();
    await expect(page).toHaveURL(/\/timeline\?user=alice/);
    await expect(page.getByLabel("Value")).toHaveValue("alice"); // the form follows the pivot
    await expect(page.getByRole("combobox", { name: "Subject", exact: true })).toHaveValue("user");
  });

  test("host timelines skip the alert query, and alert links open the drawer", async ({ page }) => {
    await signInAs(page, ["SECURITY_ANALYST"]);
    let alertCalls = 0;
    await mockApi(page, {
      "GET /api/events": (route) => route.fulfill({ contentType: "application/json", body: JSON.stringify(events) }),
      "GET /api/alerts/timeline": (route) => {
        alertCalls++;
        return route.fulfill({ contentType: "application/json", body: JSON.stringify({ alerts: [{ alert, notes: [] }], history: [], truncated: false }) });
      }
    });
    await page.goto("/timeline?host=edge-1&window=7d");
    await expect(page.getByText("a host timeline shows events only")).toBeVisible();
    await expect(page.getByText("LOGIN_FAILURE")).toBeVisible();
    expect(alertCalls).toBe(0);

    await page.goto("/timeline?ip=198.51.100.7");
    await page.getByRole("link", { name: "Brute force from single source" }).click();
    await expect(page.getByRole("dialog", { name: "Alert details" })).toBeVisible();
  });
});

test.describe("AI assistant", () => {
  const status = (enabled: boolean) => (route: import("@playwright/test").Route) =>
    route.fulfill({ contentType: "application/json", body: JSON.stringify({ enabled, model: "claude-sonnet-5-5", perUserPerHour: 30 }) });

  test("is clearly off without a key", async ({ page }) => {
    await signInAs(page, ["SECURITY_ANALYST"]);
    await mockApi(page, { "GET /api/alerts/assistant/status": status(false) });
    await page.goto("/assistant");
    await expect(page.getByRole("heading", { name: "AI assistant is off" })).toBeVisible();
    await expect(page.getByText("ANTHROPIC_API_KEY")).toBeVisible();
  });

  test("shows the answer with checked citations and the lookups behind it", async ({ page }) => {
    await signInAs(page, ["SECURITY_ANALYST"]);
    let sent: unknown;
    await mockApi(page, {
      "GET /api/alerts/assistant/status": status(true),
      "POST /api/alerts/assistant/ask": (route) => {
        sent = route.request().postDataJSON();
        return route.fulfill({
          contentType: "application/json",
          body: JSON.stringify({
            requestId: "req-1", outcome: "ANSWERED", modelCalls: 2, model: "claude-sonnet-5-5", recordsSent: 9,
            answer: "Yes, **likely brute force**.\n- Five failures [alert:A-42]\n- First at 01:00 [event:E-1] and [event:E-404]",
            citations: [
              { kind: "alert", id: "A-42", verified: true },
              { kind: "event", id: "E-1", verified: true },
              { kind: "event", id: "E-404", verified: false }
            ],
            toolCalls: [{ name: "search_alerts", input: { ip: "203.0.113.99" }, rows: 2, error: null }],
            usage: { inputTokens: 2000, outputTokens: 200, cacheReadInputTokens: 0, cacheCreationInputTokens: 0 }
          })
        });
      }
    });
    await page.goto("/assistant?alert=A-42");
    const box = page.getByLabel("Question");
    await expect(box).toHaveValue(/alert A-42/);
    await box.fill("<img src=x onerror=alert(1)> Is 203.0.113.99 attacking us?");
    await page.getByRole("button", { name: "Ask", exact: true }).click();

    const answer = page.getByLabel("Answer");
    await expect(answer.locator("strong")).toHaveText("likely brute force");
    await expect(answer.getByRole("listitem")).toHaveCount(2); // the bullets; the lookups are folded away
    await answer.getByText("What the assistant looked up").click();
    await expect(answer.getByRole("listitem")).toHaveCount(3);
    await expect(answer).toContainText("search_alerts");
    await expect(page.locator("img")).toHaveCount(0); // the question is text, never markup
    await expect(answer.getByRole("link", { name: "alert A-42" })).toHaveAttribute("href", "/alerts?alert=A-42");
    await expect(answer.getByText("event E-404 (unverified)")).toBeVisible();
    await expect(answer.getByRole("alert")).toContainText("1 citation did not come from the assistant's lookups");
    await expect(answer).toContainText("9 records sent");
    expect(sent).toEqual({ question: "<img src=x onerror=alert(1)> Is 203.0.113.99 attacking us?", alertId: "A-42" });
  });

  test("viewers can read the page but not ask", async ({ page }) => {
    await signInAs(page, ["VIEWER"]);
    await mockApi(page, { "GET /api/alerts/assistant/status": status(true) });
    await page.goto("/assistant");
    await expect(page.getByLabel("Question")).toBeDisabled();
    await expect(page.getByRole("button", { name: "Ask", exact: true })).toBeDisabled();
  });
});

test.describe("User behaviour (UEBA)", () => {
  const t = "2026-12-13T10:00:00Z";
  const odd = {
    user: "odd", score: 85, windowEvents: 13, baselineEvents: 300, baselineActiveDays: 30,
    findings: [
      { check: "NEW_SOURCE_IP", weight: 25, summary: "First source IP 203.0.113.9 (13 events in the window; none in the previous 30 days)", evidence: {} },
      { check: "FAILURE_SPIKE", weight: 25, summary: "12 failures in the window (12 per day) against a usual 0.0 ± 0.0 per day: z = 12.0", evidence: { z: 12 } },
      { check: "NEW_EVENT_TYPE", weight: 20, summary: "First event type LOGIN_FAILURE", evidence: {} },
      { check: "RARE_HOURS", weight: 15, summary: "13 events at [03:00] UTC", evidence: {} }
    ]
  };
  const ranking = {
    windowStart: t, windowEnd: t, baselineStart: t, usersActive: 3, usersTruncated: false,
    users: [
      odd,
      { user: "steady", score: 0, windowEvents: 10, baselineEvents: 300, baselineActiveDays: 30, findings: [] },
      { user: "newbie", score: 0, windowEvents: 1, baselineEvents: 0, baselineActiveDays: 0,
        findings: [{ check: "NO_BASELINE", weight: 0, summary: "Not enough history", evidence: {} }] }
    ]
  };
  const hours = (spike: number) => Array.from({ length: 24 }, (_, h) => (h === spike ? 13 : 0));

  test("ranks flagged users and explains each point of the score", async ({ page }) => {
    await signInAs(page, ["SECURITY_ANALYST"]);
    let profileUrl: URL | undefined;
    await mockApi(page, {
      "GET /api/events/ueba/users": (route) => route.fulfill({ contentType: "application/json", body: JSON.stringify(ranking) }),
      "GET /api/events/ueba/users/odd": (route, url) => {
        profileUrl = url;
        return route.fulfill({
          contentType: "application/json",
          body: JSON.stringify({
            risk: odd, windowStart: t, windowEnd: t, baselineStart: t,
            baselineByHour: Array.from({ length: 24 }, (_, h) => (h >= 9 && h < 14 ? 60 : 0)), windowByHour: hours(3),
            baselineDays: [{ day: "2026-12-01T00:00:00Z", events: 10, failures: 0 }]
          })
        });
      }
    });
    await page.goto("/ueba");
    const list = page.getByLabel("Users by risk");
    await expect(list.getByRole("button")).toHaveCount(1); // unflagged users hidden by default
    await expect(list).toContainText("New source IP · Failure spike");
    await expect(page.getByLabel("UEBA summary")).toContainText("Without a baseline1");

    await page.getByLabel("Show unflagged").check();
    await expect(list.getByRole("button")).toHaveCount(3);

    await list.getByRole("button", { name: /odd/ }).click();
    await expect(page).toHaveURL(/user=odd/);
    const detail = page.getByLabel("User details");
    const findings = detail.getByLabel("Findings");
    await expect(findings.getByRole("listitem")).toHaveCount(4);
    await expect(findings).toContainText("203.0.113.9");
    await expect(findings).toContainText("+25");
    await expect(detail.getByLabel("Hour of day chart")).toBeVisible();
    await expect(detail.getByRole("link", { name: "Timeline" })).toHaveAttribute("href", /\/timeline\?user=odd/);
    expect(profileUrl?.searchParams.get("hours")).toBe("24");
  });

  test("a deep link opens the user, and the window is passed to the API", async ({ page }) => {
    await signInAs(page, ["VIEWER"]);
    const rankingHours: string[] = [];
    await mockApi(page, {
      "GET /api/events/ueba/users": (route, url) => {
        rankingHours.push(url.searchParams.get("hours") ?? "");
        return route.fulfill({ contentType: "application/json", body: JSON.stringify({ ...ranking, users: [] }) });
      },
      "GET /api/events/ueba/users/steady": (route) =>
        route.fulfill({
          contentType: "application/json",
          body: JSON.stringify({ risk: ranking.users[1], windowStart: t, windowEnd: t, baselineStart: t,
            baselineByHour: hours(9), windowByHour: hours(9), baselineDays: [] })
        })
    });
    await page.goto("/ueba?hours=168&user=steady");
    await expect(page.getByText("Nothing unusual in this window.")).toBeVisible();
    await expect(page.getByLabel("User details")).toContainText("Nothing unusual compared with this user's history.");
    expect(rankingHours).toContain("168");
  });
});

test.describe("Geo map", () => {
  const t = "2026-12-13T10:00:00Z";
  const sources = [
    { kind: "ip", value: "81.2.69.142", alerts: 3, maxSeverity: "HIGH", lastAlert: t },
    { kind: "ip", value: "81.2.69.143", alerts: 1, maxSeverity: "LOW", lastAlert: t },
    { kind: "ip", value: "10.0.0.5", alerts: 2, maxSeverity: "MEDIUM", lastAlert: t },
    { kind: "ip", value: "1.1.1.1", alerts: 1, maxSeverity: "LOW", lastAlert: t }
  ];
  const london = { status: "LOCATED", countryCode: "GB", country: "United Kingdom", city: "London", latitude: 51.5142, longitude: -0.0931, accuracyRadiusKm: 10 };

  test("clusters located sources, lists the rest, and credits the data", async ({ page }) => {
    await signInAs(page, ["VIEWER"]);
    let geoQuery: URLSearchParams | undefined;
    await mockApi(page, {
      "GET /api/alerts/sources": (route) => route.fulfill({ contentType: "application/json", body: JSON.stringify(sources) }),
      "GET /api/threat-intel/geo": (route, url) => {
        geoQuery = url.searchParams;
        return route.fulfill({
          contentType: "application/json",
          body: JSON.stringify({
            database: { available: true, edition: "GeoLite2-City", buildDate: t, attribution: "This product includes GeoLite2 data created by MaxMind." },
            results: [
              { ip: "81.2.69.142", ...london },
              { ip: "81.2.69.143", ...london },
              { ip: "10.0.0.5", status: "INTERNAL" },
              { ip: "1.1.1.1", status: "NOT_FOUND" }
            ]
          })
        });
      }
    });
    await page.goto("/map");
    const marker = page.getByRole("button", { name: "London: 2 IPs, 4 alerts" });
    await expect(marker).toBeVisible();
    expect(geoQuery?.getAll("ip").sort()).toEqual(["1.1.1.1", "10.0.0.5", "81.2.69.142", "81.2.69.143"]);
    await expect(page.getByLabel("Geo summary")).toContainText("1 countries");
    await expect(page.getByText("GeoLite2 data created by MaxMind")).toBeVisible();

    await marker.click();
    const ips = page.getByLabel("IPs at this location");
    await expect(ips).toContainText("81.2.69.142");
    await expect(ips).toContainText("±10 km");
    await expect(ips.getByRole("link", { name: "graph" }).first()).toHaveAttribute("href", /\/graph\?.*ip=81\.2\.69\.14/);

    const rest = page.getByLabel("Not on the map");
    await expect(rest).toContainText("10.0.0.5");
    await expect(rest).toContainText("internal address");
    await expect(rest).toContainText("1.1.1.1");
    await expect(page.getByLabel("By country")).toContainText("GB United Kingdom · 2 IPs · 4 alerts");
  });

  test("without a database every public IP is unknown and the page says why", async ({ page }) => {
    await signInAs(page, ["SECURITY_ANALYST"]);
    await mockApi(page, {
      "GET /api/alerts/sources": (route) => route.fulfill({ contentType: "application/json", body: JSON.stringify(sources) }),
      "GET /api/threat-intel/geo": (route) =>
        route.fulfill({
          contentType: "application/json",
          body: JSON.stringify({
            database: { available: false },
            results: sources.map((s) => ({ ip: s.value, status: s.value.startsWith("10.") ? "INTERNAL" : "UNAVAILABLE" }))
          })
        })
    });
    await page.goto("/map");
    await expect(page.getByRole("status")).toContainText("No GeoIP database is installed");
    await expect(page.locator(".geo-point")).toHaveCount(0);
    await expect(page.getByLabel("Not on the map")).toContainText("location unknown (no database)");
    await expect(page.getByLabel("Geo summary")).toContainText("no geo database installed");
  });
});

test.describe("Attack graph", () => {
  const t = "2026-12-13T10:00:00Z";
  const node = (id: string, hop: number, seed = false, events = 6) => ({
    id, kind: id.slice(0, id.indexOf(":")), value: id.slice(id.indexOf(":") + 1), hop, seed, events
  });
  const edge = (source: string, target: string, kind: string, events: number, types: Record<string, number>, ports: number[] = []) => ({
    source, target, kind, events, eventTypes: types, ports, firstSeen: t, lastSeen: t
  });
  const story = {
    nodes: [node("ip:203.0.113.66", 0, true), node("ip:10.0.0.5", 1), node("user:svc", 1), node("ip:10.0.0.9", 2), node("host:ws-17", 2)],
    edges: [
      edge("ip:203.0.113.66", "ip:10.0.0.5", "NETWORK", 6, { LOGIN_FAILURE: 5, LOGIN_SUCCESS: 1 }, [22]),
      edge("ip:203.0.113.66", "user:svc", "ACTED_AS", 1, { LOGIN_SUCCESS: 1 }),
      edge("ip:10.0.0.5", "ip:10.0.0.9", "NETWORK", 2, { NETWORK_FLOW: 2 }, [139, 445]),
      edge("user:svc", "host:ws-17", "ON_HOST", 2, { NETWORK_FLOW: 2 })
    ],
    truncated: false
  };

  test("lays out the path left to right with alerts, and expands from a node", async ({ page }) => {
    await signInAs(page, ["SECURITY_ANALYST"]);
    let graphQuery: URLSearchParams | undefined;
    let overlayQuery: URLSearchParams | undefined;
    await mockApi(page, {
      "GET /api/events/graph": (route, url) => {
        graphQuery = url.searchParams;
        return route.fulfill({ contentType: "application/json", body: JSON.stringify(story) });
      },
      "GET /api/alerts/entities": (route, url) => {
        overlayQuery = url.searchParams;
        return route.fulfill({
          contentType: "application/json",
          body: JSON.stringify([{ kind: "ip", value: "203.0.113.66", alerts: 3, maxSeverity: "HIGH", lastAlert: t }])
        });
      }
    });
    await page.goto("/timeline?ip=203.0.113.66&window=7d");
    await page.getByLabel("Timeline", { exact: true }).getByRole("link", { name: "Attack graph" }).click();
    await expect(page.getByRole("heading", { level: 1, name: "Attack Graph" })).toBeVisible();
    await expect(page.getByRole("heading", { name: "5 entities, 4 links" })).toBeVisible();
    expect(graphQuery?.getAll("ip")).toEqual(["203.0.113.66"]);
    expect(graphQuery?.get("hops")).toBe("1");
    expect(overlayQuery?.getAll("ip").sort()).toEqual(["10.0.0.5", "10.0.0.9", "203.0.113.66"]);
    expect(overlayQuery?.getAll("user")).toEqual(["svc"]);
    expect(overlayQuery?.getAll("host")).toEqual([]);

    const attacker = page.getByRole("button", { name: "ip 203.0.113.66, 3 alerts" });
    await expect(attacker).toContainText("external");
    const x = async (name: string) => (await page.getByRole("button", { name, exact: true }).boundingBox())!.x;
    expect(await x("ip 203.0.113.66, 3 alerts")).toBeLessThan(await x("ip 10.0.0.5"));
    expect(await x("ip 10.0.0.5")).toBeLessThan(await x("ip 10.0.0.9"));

    await page.getByRole("button", { name: "ip 10.0.0.5", exact: true }).click();
    const detail = page.getByLabel("Entity details");
    await expect(detail).toContainText("internal address");
    await expect(detail.getByLabel("Links")).toContainText("ports 139, 445");
    await expect(detail.getByLabel("Links")).toContainText("LOGIN_FAILURE ×5");
    await detail.getByRole("button", { name: "Expand from here" }).click();
    await expect(page).toHaveURL(/ip=203\.0\.113\.66.*ip=10\.0\.0\.5|ip=10\.0\.0\.5.*ip=203\.0\.113\.66/);
    await expect(page.getByLabel("Seeds", { exact: true })).toContainText("ip 10.0.0.5");
  });

  test("a cycle between two hosts still renders both", async ({ page }) => {
    await signInAs(page, ["VIEWER"]);
    await mockApi(page, {
      "GET /api/events/graph": (route) =>
        route.fulfill({
          contentType: "application/json",
          body: JSON.stringify({
            nodes: [node("ip:10.0.0.1", 0, true), node("ip:10.0.0.2", 1)],
            edges: [edge("ip:10.0.0.1", "ip:10.0.0.2", "NETWORK", 3, { NETWORK_FLOW: 3 }), edge("ip:10.0.0.2", "ip:10.0.0.1", "NETWORK", 1, { NETWORK_FLOW: 1 })],
            truncated: true
          })
        }),
      "GET /api/alerts/entities": (route) => route.fulfill({ contentType: "application/json", body: "[]" })
    });
    await page.goto("/graph?ip=10.0.0.1&window=24h&hops=2");
    await expect(page.getByRole("button", { name: "ip 10.0.0.1", exact: true })).toBeVisible();
    await expect(page.getByRole("button", { name: "ip 10.0.0.2", exact: true })).toBeVisible();
    await expect(page.getByText("Showing the strongest links only")).toBeVisible();
  });
});

test.describe("Rule playground", () => {
  const page1 = Array.from({ length: 500 }, (_, i) => ({
    id: `p1-${i}`, timestamp: new Date(Date.UTC(2026, 11, 13, 12, 0, 0) - i * 1000).toISOString(),
    eventType: "LOGIN_FAILURE", severity: "LOW", sourceIp: "198.51.100.7"
  }));
  const page2 = [{ id: "p2-0", timestamp: "2026-12-13T11:00:00Z", eventType: "LOGIN_FAILURE", severity: "LOW", sourceIp: "198.51.100.9" }];
  const fired = (id: string, group: string, trigger: string) => ({
    alert: { ...alert, id, evidence: { ...alert.evidence, groupKey: group } }, firedAt: "2026-12-13T11:50:00Z", triggerEventId: trigger
  });

  test("replays an edited draft over paged history and shows what the change gains and loses", async ({ page }) => {
    await signInAs(page, ["SECURITY_ANALYST"]);
    const eventRequests: URLSearchParams[] = [];
    let replayBody: { rule?: { threshold: { count: number } }; ruleId?: string; events: unknown[]; compareWithLive: boolean } | undefined;
    await mockApi(page, {
      "GET /api/events": (route, url) => {
        eventRequests.push(url.searchParams);
        const body = url.searchParams.get("beforeId") ? page2 : page1;
        return route.fulfill({ contentType: "application/json", body: JSON.stringify(body) });
      },
      "POST /api/rules/replay": (route) => {
        replayBody = route.request().postDataJSON();
        return route.fulfill({
          contentType: "application/json",
          body: JSON.stringify({
            ruleId: "SIEM-1008", ruleVersion: 2, ruleType: "THRESHOLD", eventsReplayed: 501,
            from: "2026-12-13T11:00:00Z", to: "2026-12-13T12:00:00Z", eventsMatchingCondition: 501, alertCount: 2,
            alertsTruncated: false,
            alerts: [fired("d-1", "198.51.100.7", "p1-490"), fired("d-2", "198.51.100.9", "p2-0")],
            topGroups: [{ group: "198.51.100.7", alerts: 1 }, { group: "198.51.100.9", alerts: 1 }],
            comparison: {
              liveVersion: 1, liveEnabled: true, liveAlertCount: 2, liveMatchedEvents: 501,
              onlyDraftAlertIds: ["d-2"], onlyLiveAlerts: [fired("l-9", "203.0.113.9", "x-1")], both: 1
            }
          })
        });
      }
    });
    await page.goto("/rules");
    await page.getByRole("link", { name: "Edit and replay over history" }).click();
    await expect(page.getByRole("heading", { level: 1, name: "Rule Playground" })).toBeVisible();

    const editor = page.getByLabel("Rule definition");
    await editor.fill((await editor.inputValue()).replace('"count": 10', '"count": 3'));
    await expect(page.getByText("(edited)")).toBeVisible();
    await page.getByRole("button", { name: "Replay", exact: true }).click();

    const result = page.getByLabel("Replay result");
    await expect(result.getByText("+1 / −1")).toBeVisible();
    await expect(result.getByLabel("Lost alerts")).toContainText("203.0.113.9");
    await expect(result.getByLabel("Replay alerts")).toContainText("new");

    // History: only the rule's event type, newest-first pages chained by the cursor.
    expect(eventRequests).toHaveLength(2);
    expect(eventRequests.every((q) => q.get("eventType") === "LOGIN_FAILURE")).toBe(true);
    expect(eventRequests[1].get("beforeId")).toBe("p1-499");
    expect(replayBody?.events).toHaveLength(501);
    expect(replayBody?.rule?.threshold.count).toBe(3);
    expect(replayBody?.compareWithLive).toBe(true);
  });

  test("an unedited rule replays by id, and invalid JSON blocks the run", async ({ page }) => {
    await signInAs(page, ["SECURITY_ANALYST"]);
    let replayBody: { ruleId?: string; rule?: unknown } | undefined;
    await mockApi(page, {
      "GET /api/events": (route) => route.fulfill({ contentType: "application/json", body: JSON.stringify(page2) }),
      "POST /api/rules/replay": (route) => {
        replayBody = route.request().postDataJSON();
        return route.fulfill({
          contentType: "application/json",
          body: JSON.stringify({
            ruleId: "SIEM-1008", ruleVersion: 1, ruleType: "THRESHOLD", eventsReplayed: 1, from: page2[0].timestamp,
            to: page2[0].timestamp, eventsMatchingCondition: 1, alertCount: 0, alertsTruncated: false, alerts: [], topGroups: []
          })
        });
      }
    });
    await page.goto("/rules/playground?rule=SIEM-1008");
    await page.getByRole("button", { name: "Replay", exact: true }).click();
    await expect(page.getByText("The rule would not have fired.")).toBeVisible();
    expect(replayBody?.ruleId).toBe("SIEM-1008");
    expect(replayBody?.rule).toBeUndefined();

    await page.getByLabel("Rule definition").fill("{ not json");
    await expect(page.getByRole("button", { name: "Replay", exact: true })).toBeDisabled();
  });

  test("viewers cannot use the playground", async ({ page }) => {
    await signInAs(page, ["VIEWER"]);
    await mockApi(page);
    await page.goto("/rules/playground");
    await expect(page.getByText("The rule playground is for analysts and managers.")).toBeVisible();
  });
});

test.describe("ATT&CK Coverage", () => {
  test("matrix shows covered, disabled-only and uncovered techniques with fired alerts", async ({ page }) => {
    await signInAs(page, ["SECURITY_ANALYST"]);
    await mockApi(page);
    await page.goto("/mitre");
    const matrix = page.getByRole("grid", { name: "ATT&CK coverage matrix" });
    await expect(matrix.getByRole("columnheader", { name: /Credential Access/ })).toBeVisible();
    const bruteForce = matrix.getByRole("gridcell", { name: /Brute Force/ });
    await expect(bruteForce).toHaveClass(/active/);
    await expect(bruteForce).toContainText("4 alerts"); // T1110.001 rolls up to T1110
    await expect(matrix.getByRole("gridcell", { name: /Network Service Discovery/ })).toHaveClass(/disabled/);
    await expect(matrix.getByRole("gridcell", { name: /OS Credential Dumping/ })).toHaveClass(/gap/);

    await expect(page.getByLabel("Mapping problems")).toContainText("SIEM-1099");
    await expect(page.getByLabel("Alerts on retired techniques")).toContainText("T1070.001");

    await bruteForce.click();
    const detail = page.getByLabel("T1110 details");
    await expect(detail).toContainText("SIEM-1008");
    await expect(detail).toContainText("via T1110.001");
    await expect(detail.getByRole("link", { name: /attack.mitre.org/ })).toHaveAttribute("href", "https://attack.mitre.org/techniques/T1110/");
  });

  test("hiding gaps and changing the alert window", async ({ page }) => {
    await signInAs(page, ["SECURITY_ANALYST"]);
    await mockApi(page);
    await page.goto("/mitre");
    const matrix = page.getByRole("grid", { name: "ATT&CK coverage matrix" });
    await page.getByLabel("Show uncovered").uncheck();
    await expect(matrix.getByRole("gridcell", { name: /OS Credential Dumping/ })).toHaveCount(0);
    const request = page.waitForRequest((r) => r.url().includes("/api/alerts/mitre?days=7"));
    await page.getByLabel("Alerts from").selectOption("7");
    await request;
  });
});

test("unknown routes fall back to the overview", async ({ page }) => {
  await signInAs(page, ["VIEWER"]);
  await mockApi(page);
  await page.goto("/does-not-exist");
  await expect(page.getByRole("heading", { level: 1, name: "Command Overview" })).toBeVisible();
  expect(alert.id).toBeTruthy();
});
