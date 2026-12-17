(function () {
    "use strict";

    function formatDuration(totalSeconds) {
        const secs = Math.max(0, Math.floor(totalSeconds));
        const mins = Math.floor(secs / 60);
        const rem = secs % 60;
        if (mins > 0) {
            return `${mins}m ${String(rem).padStart(2, "0")}s`;
        }
        return `${rem}s`;
    }

    function createCell(text, className) {
        const td = document.createElement("td");
        if (className) td.className = className;
        td.textContent = text;
        return td;
    }

    function createCodeCell(text, className) {
        const td = document.createElement("td");
        if (className) td.className = className;
        const code = document.createElement("code");
        code.textContent = text;
        td.appendChild(code);
        return td;
    }

    function createBadge(text, variantClass) {
        const span = document.createElement("span");
        span.className = `badge ${variantClass}`;
        span.textContent = text;
        return span;
    }

    /* ---------------- REGISTRATION PASSWORD STRENGTH ---------------- */
    const regPasswordInput = document.getElementById("reg-password");
    const strengthWrap = document.getElementById("password-strength-wrap");
    const strengthLabel = document.getElementById("password-strength-label");

    if (regPasswordInput && strengthWrap && strengthLabel) {
        regPasswordInput.addEventListener("input", () => {
            const val = regPasswordInput.value || "";
            if (!val) {
                strengthWrap.classList.add("hidden");
                return;
            }
            strengthWrap.classList.remove("hidden");
            let score = 0;
            if (val.length >= 8) score += 1;
            if (val.length >= 12) score += 1;
            if (/[A-Z]/.test(val) && /[a-z]/.test(val)) score += 1;
            if (/\d/.test(val)) score += 1;
            if (/[^A-Za-z0-9]/.test(val)) score += 1;

            if (score >= 4) {
                strengthLabel.textContent = "Strong";
                strengthLabel.style.color = "#6ee7b7";
            } else if (score >= 2) {
                strengthLabel.textContent = "Moderate";
                strengthLabel.style.color = "#fcd34d";
            } else {
                strengthLabel.textContent = "Weak";
                strengthLabel.style.color = "#fca5a5";
            }
        });
    }

    /* ---------------- LOGIN PORTAL LOGIC ---------------- */
    const loginForm = document.getElementById("login-form");
    const loginAlert = document.getElementById("login-alert");
    const loginSubmitBtn = document.getElementById("login-submit-btn");
    const attemptMeterWrap = document.getElementById("attempt-meter-wrap");
    const attemptMeterText = document.getElementById("attempt-meter-text");
    const attemptMeterBar = document.getElementById("attempt-meter-bar");
    const lockCountdownBox = document.getElementById("lock-countdown-box");
    const lockCountdownValue = document.getElementById("lock-countdown-value");
    let loginLockTimer = null;

    function showLoginAlert(kindClass, title, message, redirectUrl, role) {
        if (!loginAlert) return;
        loginAlert.className = `alert ${kindClass}`;
        loginAlert.replaceChildren();

        const titleEl = document.createElement("div");
        titleEl.className = "alert-title";
        titleEl.textContent = title;

        const bodyEl = document.createElement("div");
        bodyEl.className = "alert-body";
        bodyEl.textContent = message;

        loginAlert.appendChild(titleEl);
        loginAlert.appendChild(bodyEl);

        if (redirectUrl) {
            const actionWrap = document.createElement("div");
            actionWrap.className = "form-actions";
            actionWrap.style.marginTop = "0.65rem";
            const link = document.createElement("a");
            link.href = redirectUrl;
            link.className = "btn btn-primary btn-xs";
            link.textContent =
                role === "admin" ? "Open Admin Dashboard" : "Open My Session";
            actionWrap.appendChild(link);
            loginAlert.appendChild(actionWrap);
        }
    }

    function startLoginCountdown(seconds) {
        if (loginLockTimer) {
            clearInterval(loginLockTimer);
            loginLockTimer = null;
        }
        if (!lockCountdownBox || !lockCountdownValue || seconds <= 0) {
            if (lockCountdownBox) lockCountdownBox.classList.add("hidden");
            return;
        }

        let remaining = seconds;
        lockCountdownBox.classList.remove("hidden");
        lockCountdownValue.textContent = formatDuration(remaining);

        loginLockTimer = setInterval(() => {
            remaining -= 1;
            if (remaining <= 0) {
                clearInterval(loginLockTimer);
                loginLockTimer = null;
                lockCountdownValue.textContent = "0s (Unlocked — you may retry)";
                return;
            }
            lockCountdownValue.textContent = formatDuration(remaining);
        }, 1000);
    }

    function updateAttemptMeter(failedAttempts, maxAttempts, isLocked) {
        if (!attemptMeterWrap || !attemptMeterText || !attemptMeterBar) return;
        attemptMeterWrap.classList.remove("hidden");
        const pct = Math.min(100, Math.round((failedAttempts / maxAttempts) * 100));
        attemptMeterText.textContent = `${failedAttempts} / ${maxAttempts}`;
        attemptMeterBar.style.width = `${pct}%`;
        attemptMeterBar.classList.remove("fill-warning", "fill-danger");
        if (isLocked || failedAttempts >= maxAttempts) {
            attemptMeterBar.classList.add("fill-danger");
        } else if (failedAttempts >= 3) {
            attemptMeterBar.classList.add("fill-warning");
        }
    }

    if (loginForm) {
        loginForm.addEventListener("submit", async (event) => {
            event.preventDefault();
            const usernameInput = document.getElementById("username");
            const passwordInput = document.getElementById("password");
            const nextInput = document.getElementById("next-url");
            const username = usernameInput ? usernameInput.value.trim() : "";
            const password = passwordInput ? passwordInput.value : "";
            const nextUrl = nextInput ? nextInput.value : "";

            if (loginSubmitBtn) {
                loginSubmitBtn.disabled = true;
                loginSubmitBtn.textContent = "Checking Security Controls...";
            }

            try {
                const resp = await fetch("/api/login", {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify({ username, password }),
                });
                const data = await resp.json();

                if (data.success) {
                    const target = nextUrl || data.redirect_url;
                    showLoginAlert(
                        "alert-success",
                        "Authentication Successful",
                        data.message,
                        target,
                        data.role
                    );
                    updateAttemptMeter(0, data.max_attempts || 5, false);
                    startLoginCountdown(0);
                    if (nextUrl) {
                        window.location.href = nextUrl;
                    }
                } else if (data.is_locked) {
                    showLoginAlert("alert-locked", "Account Temporarily Locked", data.message);
                    updateAttemptMeter(data.failed_attempts || 5, data.max_attempts || 5, true);
                    startLoginCountdown(data.remaining_lock_seconds || 900);
                } else if (resp.status === 429) {
                    showLoginAlert("alert-warning", "Rate Limit Exceeded", data.message);
                } else {
                    showLoginAlert("alert-error", "Authentication Failed", data.message);
                    updateAttemptMeter(data.failed_attempts || 0, data.max_attempts || 5, false);
                    startLoginCountdown(0);
                }
            } catch (err) {
                showLoginAlert("alert-error", "Request Error", "Could not reach authentication server.");
            } finally {
                if (loginSubmitBtn) {
                    loginSubmitBtn.disabled = false;
                    loginSubmitBtn.textContent = "Sign In";
                }
            }
        });
    }

    // Fill demo account buttons
    document.querySelectorAll(".fill-demo-btn").forEach((btn) => {
        btn.addEventListener("click", () => {
            const u = btn.getAttribute("data-username") || "";
            const p = btn.getAttribute("data-password") || "";
            const usernameInput = document.getElementById("username");
            const passwordInput = document.getElementById("password");
            if (usernameInput) usernameInput.value = u;
            if (passwordInput) passwordInput.value = p;
        });
    });

    // Educational brute-force simulation on /login
    const runSimBtn = document.getElementById("run-sim-btn");
    const simUserSelect = document.getElementById("sim-username");
    const simLog = document.getElementById("sim-log");

    function appendSimLine(text, cssClass) {
        if (!simLog) return;
        simLog.classList.remove("hidden");
        const div = document.createElement("div");
        div.className = cssClass;
        div.textContent = text;
        simLog.appendChild(div);
        simLog.scrollTop = simLog.scrollHeight;
    }

    if (runSimBtn && simUserSelect) {
        runSimBtn.addEventListener("click", async () => {
            const targetUser = simUserSelect.value;
            runSimBtn.disabled = true;
            runSimBtn.textContent = "Running Simulation...";
            if (simLog) simLog.replaceChildren();

            appendSimLine(`Starting 5-attempt local simulation against '${targetUser}'...`, "sim-entry-warn");

            for (let attempt = 1; attempt <= 5; attempt++) {
                try {
                    const resp = await fetch("/api/login", {
                        method: "POST",
                        headers: { "Content-Type": "application/json" },
                        body: JSON.stringify({
                            username: targetUser,
                            password: `WrongPassAttempt_${attempt}`,
                        }),
                    });
                    const data = await resp.json();
                    if (data.is_locked) {
                        appendSimLine(
                            `Attempt #${attempt}: LOCKED (HTTP ${resp.status}) - ${data.message}`,
                            "sim-entry-lock"
                        );
                        updateAttemptMeter(data.failed_attempts || 5, data.max_attempts || 5, true);
                        startLoginCountdown(data.remaining_lock_seconds || 900);
                        showLoginAlert("alert-locked", "Simulation Triggered Lockout", data.message);
                        break;
                    } else if (resp.status === 429) {
                        appendSimLine(`Attempt #${attempt}: RATE LIMITED - ${data.message}`, "sim-entry-warn");
                    } else {
                        appendSimLine(
                            `Attempt #${attempt}: FAILED (delay=${data.delay_applied}s, remaining=${data.remaining_attempts})`,
                            "sim-entry-warn"
                        );
                        updateAttemptMeter(data.failed_attempts || attempt, data.max_attempts || 5, false);
                    }
                } catch (err) {
                    appendSimLine(`Attempt #${attempt}: Network error`, "sim-entry-lock");
                    break;
                }
            }

            runSimBtn.disabled = false;
            runSimBtn.textContent = "Simulate 5 Failed Logins";
        });
    }

    /* ---------------- INTERACTIVE CHARTS (OFFLINE CANVAS) ---------------- */
    const timelineCanvas = document.getElementById("activity-timeline-chart");
    const timelineTooltip = document.getElementById("timeline-tooltip");
    const donutCanvas = document.getElementById("event-breakdown-chart");
    const donutTooltip = document.getElementById("donut-tooltip");
    const breakdownLegend = document.getElementById("event-breakdown-legend");

    const EVENT_COLORS = {
        LOGIN_SUCCESS: "#10b981",
        FAILED_LOGIN: "#f59e0b",
        ACCOUNT_LOCKED: "#ef4444",
        LOGIN_BLOCKED_LOCKED: "#f97316",
        RATE_LIMITED: "#a855f7",
        SUSPICIOUS_ACTIVITY: "#ec4899",
        ACCOUNT_UNLOCKED: "#38bdf8",
        USER_REGISTERED: "#3b82f6",
        LOGOUT: "#64748b",
        DEMO_RESET: "#94a3b8",
    };

    let timelineHitRegions = [];
    let donutSlices = [];
    let latestActivityStats = null;

    function drawTimelineChart(stats) {
        if (!timelineCanvas) return;
        const ctx = timelineCanvas.getContext("2d");
        if (!ctx) return;

        const dpr = window.devicePixelRatio || 1;
        const width = timelineCanvas.parentElement.clientWidth || 520;
        const height = 240;
        timelineCanvas.width = width * dpr;
        timelineCanvas.height = height * dpr;
        timelineCanvas.style.width = `${width}px`;
        timelineCanvas.style.height = `${height}px`;
        ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
        ctx.clearRect(0, 0, width, height);

        const timeline = (stats && stats.timeline) || [];
        timelineHitRegions = [];

        if (timeline.length === 0) {
            ctx.fillStyle = "#94a3b8";
            ctx.font = "14px Segoe UI, sans-serif";
            ctx.textAlign = "center";
            ctx.fillText("No login attempts recorded yet.", width / 2, height / 2);
            return;
        }

        const pad = { top: 18, right: 16, bottom: 36, left: 36 };
        const plotW = Math.max(80, width - pad.left - pad.right);
        const plotH = Math.max(80, height - pad.top - pad.bottom);

        const maxTotal = Math.max(
            2,
            ...timeline.map((b) => Math.max(b.success + b.failed + b.blocked, 1))
        );

        // Gridlines
        ctx.strokeStyle = "rgba(148, 163, 184, 0.16)";
        ctx.lineWidth = 1;
        ctx.fillStyle = "#94a3b8";
        ctx.font = "11px Segoe UI, sans-serif";
        ctx.textAlign = "right";

        const steps = 4;
        for (let i = 0; i <= steps; i++) {
            const val = Math.round((maxTotal / steps) * i);
            const y = pad.top + plotH - (plotH * i) / steps;
            ctx.beginPath();
            ctx.moveTo(pad.left, y);
            ctx.lineTo(pad.left + plotW, y);
            ctx.stroke();
            ctx.fillText(String(val), pad.left - 8, y + 4);
        }

        const slotW = plotW / timeline.length;
        const barW = Math.min(40, Math.max(14, slotW * 0.52));

        timeline.forEach((bucket, idx) => {
            const x = pad.left + idx * slotW + (slotW - barW) / 2;
            const total = bucket.success + bucket.failed + bucket.blocked;

            let yCursor = pad.top + plotH;
            const segments = [
                { val: bucket.success, color: "#10b981" },
                { val: bucket.failed, color: "#f59e0b" },
                { val: bucket.blocked, color: "#ef4444" },
            ];

            segments.forEach((seg) => {
                if (seg.val <= 0) return;
                const segH = (seg.val / maxTotal) * plotH;
                yCursor -= segH;
                ctx.fillStyle = seg.color;
                ctx.fillRect(x, yCursor, barW, segH);
            });

            // X-axis label
            ctx.fillStyle = "#94a3b8";
            ctx.font = "11px Consolas, monospace";
            ctx.textAlign = "center";
            ctx.fillText(bucket.label, x + barW / 2, pad.top + plotH + 18);

            timelineHitRegions.push({
                x: pad.left + idx * slotW,
                w: slotW,
                bucket,
                total,
            });
        });
    }

    function drawDonutChart(stats, filterDropdown) {
        if (!donutCanvas) return;
        const ctx = donutCanvas.getContext("2d");
        if (!ctx) return;

        const dpr = window.devicePixelRatio || 1;
        const size = 210;
        donutCanvas.width = size * dpr;
        donutCanvas.height = size * dpr;
        donutCanvas.style.width = `${size}px`;
        donutCanvas.style.height = `${size}px`;
        ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
        ctx.clearRect(0, 0, size, size);

        const breakdown = (stats && stats.event_breakdown) || [];
        const total = breakdown.reduce((acc, item) => acc + item.count, 0);
        donutSlices = [];

        if (breakdownLegend) {
            breakdownLegend.replaceChildren();
        }

        const cx = size / 2;
        const cy = size / 2;
        const outerR = 86;
        const innerR = 54;

        if (total === 0) {
            ctx.strokeStyle = "#26344d";
            ctx.lineWidth = 22;
            ctx.beginPath();
            ctx.arc(cx, cy, (outerR + innerR) / 2, 0, Math.PI * 2);
            ctx.stroke();

            ctx.fillStyle = "#94a3b8";
            ctx.font = "12px Segoe UI, sans-serif";
            ctx.textAlign = "center";
            ctx.fillText("No events", cx, cy + 4);
            return;
        }

        let startAngle = -Math.PI / 2;
        breakdown.forEach((item, index) => {
            const frac = item.count / total;
            const sweep = frac * Math.PI * 2;
            const endAngle = startAngle + sweep;
            const color = EVENT_COLORS[item.event_type] || `hsl(${(index * 55) % 360}, 70%, 55%)`;

            ctx.fillStyle = color;
            ctx.beginPath();
            ctx.arc(cx, cy, outerR, startAngle, endAngle);
            ctx.arc(cx, cy, innerR, endAngle, startAngle, true);
            ctx.closePath();
            ctx.fill();

            donutSlices.push({
                startAngle,
                endAngle,
                event_type: item.event_type,
                count: item.count,
                pct: Math.round(frac * 100),
            });

            if (breakdownLegend) {
                const row = document.createElement("div");
                row.className = "breakdown-item";
                row.title = "Click to filter audit logs by this event type";

                const left = document.createElement("div");
                left.className = "breakdown-left";
                const dot = document.createElement("span");
                dot.className = "dot";
                dot.style.background = color;
                const lbl = document.createElement("span");
                lbl.className = "breakdown-label";
                lbl.textContent = item.event_type;
                left.appendChild(dot);
                left.appendChild(lbl);

                const countEl = document.createElement("strong");
                countEl.textContent = `${item.count} (${Math.round(frac * 100)}%)`;

                row.appendChild(left);
                row.appendChild(countEl);
                row.addEventListener("click", () => {
                    if (filterDropdown) {
                        filterDropdown.value = item.event_type;
                        filterDropdown.dispatchEvent(new Event("change"));
                    }
                });
                breakdownLegend.appendChild(row);
            }

            startAngle = endAngle;
        });

        // Center total label
        ctx.fillStyle = "#e2e8f0";
        ctx.font = "bold 20px Segoe UI, sans-serif";
        ctx.textAlign = "center";
        ctx.fillText(String(total), cx, cy + 3);
        ctx.fillStyle = "#94a3b8";
        ctx.font = "11px Segoe UI, sans-serif";
        ctx.fillText("EVENTS", cx, cy + 19);
    }

    if (timelineCanvas && timelineTooltip) {
        timelineCanvas.addEventListener("mousemove", (ev) => {
            const rect = timelineCanvas.getBoundingClientRect();
            const mx = ev.clientX - rect.left;
            const my = ev.clientY - rect.top;
            const hit = timelineHitRegions.find((r) => mx >= r.x && mx <= r.x + r.w);
            if (!hit) {
                timelineTooltip.classList.add("hidden");
                return;
            }
            const b = hit.bucket;
            timelineTooltip.textContent = `${b.label} — Success: ${b.success}, Failed: ${b.failed}, Blocked: ${b.blocked}`;
            timelineTooltip.style.left = `${Math.min(rect.width - 180, Math.max(8, mx + 10))}px`;
            timelineTooltip.style.top = `${Math.max(8, my - 32)}px`;
            timelineTooltip.classList.remove("hidden");
        });

        timelineCanvas.addEventListener("mouseleave", () => {
            timelineTooltip.classList.add("hidden");
        });
    }

    if (donutCanvas && donutTooltip) {
        donutCanvas.addEventListener("mousemove", (ev) => {
            const rect = donutCanvas.getBoundingClientRect();
            const mx = ev.clientX - rect.left;
            const my = ev.clientY - rect.top;
            const cx = rect.width / 2;
            const cy = rect.height / 2;
            const dx = mx - cx;
            const dy = my - cy;
            const dist = Math.hypot(dx, dy);

            if (dist < 54 || dist > 86 || donutSlices.length === 0) {
                donutTooltip.classList.add("hidden");
                return;
            }

            let angle = Math.atan2(dy, dx);
            if (angle < -Math.PI / 2) angle += Math.PI * 2;
            const slice = donutSlices.find((s) => angle >= s.startAngle && angle <= s.endAngle);
            if (!slice) {
                donutTooltip.classList.add("hidden");
                return;
            }

            donutTooltip.textContent = `${slice.event_type}: ${slice.count} (${slice.pct}%)`;
            donutTooltip.style.left = `${Math.max(4, mx - 50)}px`;
            donutTooltip.style.top = `${Math.max(4, my - 32)}px`;
            donutTooltip.classList.remove("hidden");
        });

        donutCanvas.addEventListener("mouseleave", () => {
            donutTooltip.classList.add("hidden");
        });
    }

    /* ---------------- DASHBOARD LOGIC ---------------- */
    const accountsTbody = document.getElementById("accounts-tbody");
    const suspiciousIpsTbody = document.getElementById("suspicious-ips-tbody");
    const ipTrackingTbody = document.getElementById("ip-tracking-tbody");
    const auditLogsTbody = document.getElementById("audit-logs-tbody");
    const logEventFilter = document.getElementById("log-event-filter");
    const logSearchInput = document.getElementById("log-search-input");
    const exportCsvBtn = document.getElementById("export-csv-btn");
    const autoRefreshToggle = document.getElementById("auto-refresh-toggle");
    const refreshBtn = document.getElementById("refresh-dashboard-btn");
    const resetDemoBtn = document.getElementById("reset-demo-btn");

    function syncExportCsvLink() {
        if (!exportCsvBtn) return;
        const eventType = logEventFilter ? logEventFilter.value : "ALL";
        const search = logSearchInput ? logSearchInput.value.trim() : "";
        const params = new URLSearchParams({ event_type: eventType, search });
        exportCsvBtn.href = `/api/export-logs?${params.toString()}`;
    }

    function renderSuspiciousIpsTable(rows) {
        if (!suspiciousIpsTbody) return;
        suspiciousIpsTbody.replaceChildren();

        if (!rows || rows.length === 0) {
            const tr = document.createElement("tr");
            const td = createCell("No suspicious IP addresses detected yet.", "empty-cell");
            td.colSpan = 7;
            tr.appendChild(td);
            suspiciousIpsTbody.appendChild(tr);
            return;
        }

        rows.forEach((item) => {
            const tr = document.createElement("tr");
            tr.appendChild(createCodeCell(item.ip_address));

            const sevTd = document.createElement("td");
            sevTd.appendChild(
                createBadge(item.severity, `badge-sev-${String(item.severity).toLowerCase()}`)
            );
            tr.appendChild(sevTd);

            const scoreTd = document.createElement("td");
            const wrap = document.createElement("div");
            wrap.className = "inline-progress";
            const label = document.createElement("span");
            label.textContent = `${item.risk_score}/100`;
            const track = document.createElement("div");
            track.className = "mini-track";
            const fill = document.createElement("div");
            fill.className = "mini-fill";
            if (item.risk_score >= 75) {
                fill.classList.add("fill-danger");
            } else if (item.risk_score >= 50) {
                fill.classList.add("fill-warning");
            }
            fill.style.width = `${Math.min(100, item.risk_score)}%`;
            track.appendChild(fill);
            wrap.appendChild(label);
            wrap.appendChild(track);
            scoreTd.appendChild(wrap);
            tr.appendChild(scoreTd);

            tr.appendChild(createCell(`${item.failed_attempts} / ${item.total_attempts}`));
            tr.appendChild(createCell(String(item.distinct_usernames)));
            tr.appendChild(createCell(item.reasons));
            tr.appendChild(createCell(item.last_seen_at, "nowrap"));
            suspiciousIpsTbody.appendChild(tr);
        });
    }

    function renderAccountsTable(accounts) {
        if (!accountsTbody) return;
        accountsTbody.replaceChildren();

        accounts.forEach((acc) => {
            const tr = document.createElement("tr");

            const userTd = document.createElement("td");
            const strong = document.createElement("strong");
            strong.textContent = acc.username;
            userTd.appendChild(strong);
            tr.appendChild(userTd);

            const roleTd = document.createElement("td");
            roleTd.appendChild(createBadge(acc.role, "badge-info"));
            tr.appendChild(roleTd);

            const statusTd = document.createElement("td");
            statusTd.appendChild(
                acc.is_locked
                    ? createBadge("LOCKED", "badge-locked")
                    : createBadge("ACTIVE", "badge-active")
            );
            tr.appendChild(statusTd);

            const progTd = document.createElement("td");
            const wrap = document.createElement("div");
            wrap.className = "inline-progress";
            const label = document.createElement("span");
            label.textContent = `${acc.failed_attempts} / ${acc.max_attempts}`;
            const track = document.createElement("div");
            track.className = "mini-track";
            const fill = document.createElement("div");
            fill.className = "mini-fill";
            if (acc.is_locked) {
                fill.classList.add("fill-danger");
            } else if (acc.failed_attempts >= 3) {
                fill.classList.add("fill-warning");
            }
            fill.style.width = `${Math.min(100, Math.round((acc.failed_attempts / acc.max_attempts) * 100))}%`;
            track.appendChild(fill);
            wrap.appendChild(label);
            wrap.appendChild(track);
            progTd.appendChild(wrap);
            tr.appendChild(progTd);

            const remTd = createCell(acc.remaining_formatted, "countdown-cell");
            remTd.setAttribute("data-locked", acc.is_locked ? "1" : "0");
            remTd.setAttribute("data-remaining", String(acc.remaining_seconds || 0));
            tr.appendChild(remTd);

            tr.appendChild(createCodeCell(acc.last_failed_ip));

            const lastLoginTd = document.createElement("td");
            lastLoginTd.appendChild(document.createTextNode(acc.last_login_at));
            if (acc.last_login_ip && acc.last_login_ip !== "—") {
                lastLoginTd.appendChild(document.createTextNode(" ("));
                const ipCode = document.createElement("code");
                ipCode.textContent = acc.last_login_ip;
                lastLoginTd.appendChild(ipCode);
                lastLoginTd.appendChild(document.createTextNode(")"));
            }
            tr.appendChild(lastLoginTd);

            const actionTd = document.createElement("td");
            if (acc.is_locked) {
                const unlockBtn = document.createElement("button");
                unlockBtn.type = "button";
                unlockBtn.className = "btn btn-xs btn-outline unlock-account-btn";
                unlockBtn.setAttribute("data-username", acc.username);
                unlockBtn.textContent = "Unlock";
                actionTd.appendChild(unlockBtn);
            } else {
                const dash = document.createElement("span");
                dash.className = "muted";
                dash.textContent = "—";
                actionTd.appendChild(dash);
            }
            tr.appendChild(actionTd);

            accountsTbody.appendChild(tr);
        });
    }

    function renderIpTrackingTable(rows) {
        if (!ipTrackingTbody) return;
        ipTrackingTbody.replaceChildren();

        if (!rows || rows.length === 0) {
            const tr = document.createElement("tr");
            const td = createCell("No login attempts recorded yet.", "empty-cell");
            td.colSpan = 5;
            tr.appendChild(td);
            ipTrackingTbody.appendChild(tr);
            return;
        }

        rows.forEach((row) => {
            const tr = document.createElement("tr");
            tr.appendChild(createCodeCell(row.ip_address));

            const userTd = document.createElement("td");
            const strong = document.createElement("strong");
            strong.textContent = row.username;
            userTd.appendChild(strong);
            tr.appendChild(userTd);

            const failTd = document.createElement("td");
            const badgeClass =
                row.failed_attempts >= 5
                    ? "badge-locked"
                    : row.failed_attempts > 0
                    ? "badge-warning"
                    : "badge-active";
            failTd.appendChild(createBadge(String(row.failed_attempts), badgeClass));
            tr.appendChild(failTd);

            tr.appendChild(createCell(String(row.total_attempts)));
            tr.appendChild(createCell(row.last_attempt_at));
            ipTrackingTbody.appendChild(tr);
        });
    }

    function renderAuditLogsTable(logs) {
        if (!auditLogsTbody) return;
        auditLogsTbody.replaceChildren();

        if (!logs || logs.length === 0) {
            const tr = document.createElement("tr");
            const td = createCell("No security audit logs match the current filter.", "empty-cell");
            td.colSpan = 6;
            tr.appendChild(td);
            auditLogsTbody.appendChild(tr);
            return;
        }

        logs.forEach((log) => {
            const tr = document.createElement("tr");
            tr.appendChild(createCell(log.timestamp, "nowrap"));
            tr.appendChild(createCodeCell(log.event_type));

            const userTd = document.createElement("td");
            const strong = document.createElement("strong");
            strong.textContent = log.username;
            userTd.appendChild(strong);
            tr.appendChild(userTd);

            tr.appendChild(createCodeCell(log.ip_address));

            const statusTd = document.createElement("td");
            statusTd.appendChild(
                createBadge(log.status, `badge-${String(log.status).toLowerCase()}`)
            );
            tr.appendChild(statusTd);

            tr.appendChild(createCell(log.details));
            auditLogsTbody.appendChild(tr);
        });
    }

    async function refreshDashboard() {
        if (!accountsTbody) return;
        syncExportCsvLink();
        const eventType = logEventFilter ? logEventFilter.value : "ALL";
        const search = logSearchInput ? logSearchInput.value.trim() : "";
        const params = new URLSearchParams({ event_type: eventType, search });

        try {
            const resp = await fetch(`/api/dashboard?${params.toString()}`);
            if (!resp.ok) return;
            const data = await resp.json();

            const m = data.metrics;
            const stats = data.activity_stats || {};
            const setText = (id, value) => {
                const el = document.getElementById(id);
                if (el) el.textContent = String(value);
            };
            setText("metric-total-attempts", m.total_attempts);
            setText("metric-successful-logins", m.successful_logins);
            setText("metric-failed-attempts", m.failed_attempts);
            setText("metric-locked-accounts", m.locked_accounts);
            setText("metric-total-accounts", m.total_accounts);
            setText("metric-blocked-attempts", m.blocked_attempts);
            setText("metric-lockout-events", m.lockout_events);
            setText("metric-suspicious-ips", m.suspicious_ips || 0);
            setText("stat-success-rate", `${stats.success_rate ?? 0}%`);
            setText("stat-failure-rate", `${stats.failure_rate ?? 0}%`);
            setText("stat-avg-delay", `${stats.avg_delay_seconds ?? 0}s`);
            setText("dashboard-updated-at", data.server_time);

            renderSuspiciousIpsTable(data.suspicious_ips);
            renderAccountsTable(data.accounts);
            renderIpTrackingTable(data.ip_tracking);
            renderAuditLogsTable(data.logs);

            latestActivityStats = stats;
            drawTimelineChart(stats);
            drawDonutChart(stats, logEventFilter);
        } catch (err) {
            // Silently ignore transient polling errors
        }
    }

    if (accountsTbody) {
        // Render initial charts from server-embedded JSON
        const statsEl = document.getElementById("initial-activity-stats");
        if (statsEl) {
            try {
                latestActivityStats = JSON.parse(statsEl.textContent || "{}");
                drawTimelineChart(latestActivityStats);
                drawDonutChart(latestActivityStats, logEventFilter);
            } catch (err) {
                // Ignore parse error
            }
        }

        window.addEventListener("resize", () => {
            if (latestActivityStats) {
                drawTimelineChart(latestActivityStats);
            }
        });

        // Manual account unlock click delegation
        accountsTbody.addEventListener("click", async (ev) => {
            const btn = ev.target.closest(".unlock-account-btn");
            if (!btn) return;
            const uname = btn.getAttribute("data-username");
            if (!uname) return;
            btn.disabled = true;
            btn.textContent = "Unlocking...";
            try {
                await fetch(`/api/unlock/${encodeURIComponent(uname)}`, { method: "POST" });
                await refreshDashboard();
            } finally {
                btn.disabled = false;
            }
        });

        // Tick down active lockout countdowns every second in the UI
        setInterval(() => {
            let needsRefresh = false;
            document.querySelectorAll(".countdown-cell[data-locked='1']").forEach((cell) => {
                const current = parseInt(cell.getAttribute("data-remaining") || "0", 10);
                if (current > 1) {
                    const next = current - 1;
                    cell.setAttribute("data-remaining", String(next));
                    cell.textContent = formatDuration(next);
                } else {
                    cell.textContent = "Unlocking...";
                    needsRefresh = true;
                }
            });
            if (needsRefresh) {
                refreshDashboard();
            }
        }, 1000);

        setInterval(() => {
            if (autoRefreshToggle && autoRefreshToggle.checked) {
                refreshDashboard();
            }
        }, 5000);

        if (refreshBtn) {
            refreshBtn.addEventListener("click", refreshDashboard);
        }
        if (logEventFilter) {
            logEventFilter.addEventListener("change", refreshDashboard);
        }
        if (logSearchInput) {
            logSearchInput.addEventListener("input", refreshDashboard);
        }
        if (resetDemoBtn) {
            resetDemoBtn.addEventListener("click", async () => {
                resetDemoBtn.disabled = true;
                try {
                    await fetch("/api/demo-reset", { method: "POST" });
                    await refreshDashboard();
                } finally {
                    resetDemoBtn.disabled = false;
                }
            });
        }
    }
})();
