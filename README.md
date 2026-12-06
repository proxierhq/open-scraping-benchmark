# Open Scraping Benchmark

Daily, reproducible, open-source benchmark comparing the top 20 open-source web scraping tools across 120+ real public websites — measuring **Success Rate (%)**, **Speed (p50/p95 latency)**, and **Memory Usage (p50/p95 container cgroup peak MB)**.

Live interactive leaderboard & "Test Any Domain" tool: **[proxier.com/benchmarks/open-scraping](https://proxier.com/benchmarks/open-scraping)**

## Methodology Highlights

- **One Contender Per Tool:** Each open-source tool is evaluated strictly in its upstream default or flagship configuration (single contender per tool; no split variants).
- **Isolated Container Execution:** Every contender runs in its own container (`POST /scrape`, concurrency = 1 active attempt per container during measurement) with Linux cgroup peak memory sampling so browser child processes (Chromium/Firefox) are accurately accounted for.
- **Fresh Residential Proxy Sessions:** Every attempt uses a fresh residential proxy session (`-session-{session}`) so no two attempts share an exit IP.
- **Runner Location:** Daily runs execute from **EU (Helsinki)**.
- **Hybrid Tiered Verdict Engine:**
  - **Tier 1 (`--judge=none`, default):** Pure deterministic Go rules (`pass` / `blocked` / `error`) — runs locally with zero API keys.
  - **Tier 2 (`--judge=jev`, optional):** Pluggable semantic judge invoked only on Tier 1 ambiguous pages and unknown live-test domains, with a pinned model ID, 3s timeout, daily budget cap, graceful fallback to Tier 1, and full `verdict_source` + confidence metadata recorded in JSON.
- **Ranking Order:** 1) Success Rate (%), 2) Speed (p50 latency ms, lower is better), 3) Memory (p50 peak MB, lower is better).
- **Rolling 30-Day Snapshots:** Daily compact JSON summaries (verdicts, timing, memory, and metadata — never scraped HTML) are published under `results/daily/YYYY-MM-DD.json` on a rolling 30-day window.

## Licensing & Attribution

- **Source code:** [MIT License](./LICENSE)
- **Published benchmark datasets (`results/daily/`):** [CC BY 4.0](./DATA-LICENSE)

If you cite, chart, or republish data from Open Scraping Benchmark, please include visible attribution and a link back to Proxier:

> Data source: [Proxier — Open Scraping Benchmark](https://proxier.com/benchmarks/open-scraping) (CC BY 4.0)
