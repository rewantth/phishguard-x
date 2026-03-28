(function () {
    function createIcons() {
        if (window.lucide && typeof window.lucide.createIcons === "function") {
            window.lucide.createIcons();
        }
    }

    function byId(id) {
        return document.getElementById(id);
    }

    function findSampleById(sampleId) {
        const groups = window.PHISHGUARD_SAMPLE_LIBRARY || {};
        const combined = [...(groups.phishing || []), ...(groups.legitimate || [])];
        return combined.find((sample) => sample.id === sampleId);
    }

    function randomSample(type) {
        const samples = (window.PHISHGUARD_SAMPLE_LIBRARY && window.PHISHGUARD_SAMPLE_LIBRARY[type]) || [];
        if (!samples.length) {
            return null;
        }
        return samples[Math.floor(Math.random() * samples.length)];
    }

    function applySample(sample) {
        const form = byId("analysisForm");
        if (!form || !sample) {
            return;
        }

        const fieldMap = {
            sender_display_name: sample.sender_display_name || "",
            sender_email_address: sample.sender_email_address || "",
            email_subject: sample.email_subject || "",
            email_body: sample.email_body || "",
            urls_text: sample.urls_text || "",
            displayed_link_text: sample.displayed_link_text || "",
            actual_destination_url: sample.actual_destination_url || "",
            raw_headers: sample.raw_headers || "",
        };

        Object.entries(fieldMap).forEach(([name, value]) => {
            const field = form.querySelector(`[name="${name}"]`);
            if (field) {
                field.value = value;
            }
        });

        form.scrollIntoView({ behavior: "smooth", block: "center" });
    }

    function initSampleButtons() {
        const sampleButtons = document.querySelectorAll("[data-sample-id]");
        sampleButtons.forEach((button) => {
            button.addEventListener("click", () => {
                sampleButtons.forEach((item) => item.classList.remove("is-active"));
                button.classList.add("is-active");
                applySample(findSampleById(button.dataset.sampleId));
            });
        });

        const phishingButton = byId("loadPhishingSample");
        if (phishingButton) {
            phishingButton.addEventListener("click", () => applySample(randomSample("phishing")));
        }

        const legitButton = byId("loadLegitSample");
        if (legitButton) {
            legitButton.addEventListener("click", () => applySample(randomSample("legitimate")));
        }

        const clearButton = byId("clearFormButton");
        const form = byId("analysisForm");
        if (clearButton && form) {
            clearButton.addEventListener("click", () => {
                sampleButtons.forEach((item) => item.classList.remove("is-active"));
                form.reset();
            });
        }
    }

    function initLoadingOverlay() {
        const form = byId("analysisForm");
        const overlay = byId("loadingOverlay");
        if (!form || !overlay) {
            return;
        }

        form.addEventListener("submit", () => {
            overlay.classList.add("visible");
            overlay.setAttribute("aria-hidden", "false");
        });
    }

    function severityColor(score) {
        if (score >= 75) {
            return "#ff4d7d";
        }
        if (score >= 50) {
            return "#ff8c42";
        }
        if (score >= 25) {
            return "#ffd166";
        }
        return "#52d6ff";
    }

    function animateScoreCounter() {
        const counter = byId("scoreCounter");
        if (!counter) {
            return;
        }
        const target = Number(counter.dataset.score || 0);
        let current = 0;
        const increment = Math.max(1, Math.round(target / 40));
        const interval = setInterval(() => {
            current += increment;
            if (current >= target) {
                current = target;
                clearInterval(interval);
            }
            counter.textContent = String(current);
        }, 24);
    }

    function initScoreChart(analysis) {
        const canvas = byId("scoreChart");
        if (!canvas || typeof Chart === "undefined") {
            return;
        }

        const score = Number(analysis.score || 0);
        new Chart(canvas, {
            type: "doughnut",
            data: {
                labels: ["Threat score", "Remaining"],
                datasets: [
                    {
                        data: [score, Math.max(0, 100 - score)],
                        backgroundColor: [severityColor(score), "rgba(255,255,255,0.08)"],
                        borderWidth: 0,
                        hoverOffset: 0,
                    },
                ],
            },
            options: {
                animation: {
                    duration: 1400,
                },
                cutout: "78%",
                plugins: {
                    legend: {
                        display: false,
                    },
                    tooltip: {
                        enabled: true,
                    },
                },
            },
        });
    }

    function initCategoryChart(analysis) {
        const canvas = byId("categoryChart");
        if (!canvas || typeof Chart === "undefined") {
            return;
        }
        const categories = analysis.category_breakdown || [];
        new Chart(canvas, {
            type: "bar",
            data: {
                labels: categories.map((item) => item.label),
                datasets: [
                    {
                        label: "Risk score",
                        data: categories.map((item) => item.score),
                        borderRadius: 14,
                        backgroundColor: [
                            "#52d6ff",
                            "#4bb0ff",
                            "#7f7bff",
                            "#c044ff",
                            "#ff5fd2",
                            "#ff6b6b",
                        ],
                    },
                ],
            },
            options: {
                indexAxis: "y",
                maintainAspectRatio: false,
                scales: {
                    x: {
                        min: 0,
                        max: 100,
                        grid: {
                            color: "rgba(255,255,255,0.08)",
                        },
                        ticks: {
                            color: "rgba(255,255,255,0.72)",
                        },
                    },
                    y: {
                        grid: {
                            display: false,
                        },
                        ticks: {
                            color: "rgba(255,255,255,0.86)",
                        },
                    },
                },
                plugins: {
                    legend: {
                        display: false,
                    },
                },
            },
        });
    }

    function buildReportText(analysis) {
        const lines = [
            "PhishGuard X Investigation Report",
            `Analysis ID: ${analysis.analysis_id}`,
            `Threat Score: ${analysis.score}/100`,
            `Severity: ${analysis.severity}`,
            `Confidence: ${analysis.confidence}%`,
            "",
            "Summary",
            analysis.executive_summary,
            "",
            "Verdict",
            analysis.verdict,
            "",
            "Triggered Rules",
        ];

        (analysis.findings || []).forEach((finding) => {
            lines.push(`- ${finding.rule_id}: ${finding.title} (+${finding.score_contribution})`);
            lines.push(`  Explanation: ${finding.explanation}`);
            lines.push(`  Evidence: ${(finding.evidence || []).join("; ")}`);
        });

        lines.push("");
        lines.push("Recommendations");
        (analysis.recommendations || []).forEach((item) => lines.push(`- ${item}`));
        return lines.join("\n");
    }

    function exportJson(filename, data) {
        const blob = new Blob([JSON.stringify(data, null, 2)], { type: "application/json" });
        const url = URL.createObjectURL(blob);
        const anchor = document.createElement("a");
        anchor.href = url;
        anchor.download = filename;
        document.body.appendChild(anchor);
        anchor.click();
        anchor.remove();
        URL.revokeObjectURL(url);
    }

    function initReportActions(analysis) {
        const copyButton = byId("copyReportButton");
        if (copyButton) {
            copyButton.addEventListener("click", async () => {
                const original = copyButton.innerHTML;
                try {
                    await navigator.clipboard.writeText(buildReportText(analysis));
                    copyButton.innerHTML = '<i data-lucide="check"></i>Copied';
                    createIcons();
                } catch (_error) {
                    copyButton.innerHTML = '<i data-lucide="triangle-alert"></i>Clipboard blocked';
                    createIcons();
                }
                setTimeout(() => {
                    copyButton.innerHTML = original;
                    createIcons();
                }, 2200);
            });
        }

        const exportButton = byId("exportReportButton");
        if (exportButton) {
            exportButton.addEventListener("click", () => {
                exportJson(`phishguardx-report-${analysis.analysis_id}.json`, analysis);
            });
        }
    }

    function initResultDashboard() {
        const script = byId("analysisData");
        if (!script) {
            return;
        }
        const analysis = JSON.parse(script.textContent);
        initScoreChart(analysis);
        initCategoryChart(analysis);
        initReportActions(analysis);
        animateScoreCounter();
    }

    function initRevealAnimations() {
        const reduceMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
        const revealTargets = document.querySelectorAll(
            ".hero-copy > *, .hero-panel, .section-heading, .glass-card, .result-header, .dashboard-banner-grid > *"
        );

        if (reduceMotion) {
            revealTargets.forEach((item) => item.classList.add("is-visible"));
            return;
        }

        revealTargets.forEach((item, index) => {
            item.classList.add("reveal-item");
            item.style.setProperty("--reveal-delay", `${Math.min(index * 40, 320)}ms`);
        });

        const observer = new IntersectionObserver(
            (entries) => {
                entries.forEach((entry) => {
                    if (entry.isIntersecting) {
                        entry.target.classList.add("is-visible");
                        observer.unobserve(entry.target);
                    }
                });
            },
            { threshold: 0.12, rootMargin: "0px 0px -6% 0px" }
        );

        revealTargets.forEach((item) => observer.observe(item));
    }

    function initNavHighlight() {
        const navLinks = Array.from(document.querySelectorAll(".nav-links a[href*='#']"));
        const sections = navLinks
            .map((link) => document.querySelector(link.getAttribute("href").replace(/^[^#]*/, "")))
            .filter(Boolean);

        if (!navLinks.length || !sections.length) {
            return;
        }

        const activateLink = (id) => {
            navLinks.forEach((link) => {
                const target = link.getAttribute("href").split("#")[1];
                link.classList.toggle("active", target === id);
            });
        };

        const observer = new IntersectionObserver(
            (entries) => {
                const visible = entries
                    .filter((entry) => entry.isIntersecting)
                    .sort((left, right) => right.intersectionRatio - left.intersectionRatio)[0];
                if (visible && visible.target.id) {
                    activateLink(visible.target.id);
                }
            },
            { threshold: [0.2, 0.45, 0.7], rootMargin: "-12% 0px -50% 0px" }
        );

        sections.forEach((section) => observer.observe(section));
    }

    document.addEventListener("DOMContentLoaded", () => {
        createIcons();
        initSampleButtons();
        initLoadingOverlay();
        initResultDashboard();
        initRevealAnimations();
        initNavHighlight();
    });
})();
