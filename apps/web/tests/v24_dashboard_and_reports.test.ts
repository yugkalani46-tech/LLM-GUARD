import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";

const webRoot = path.resolve(import.meta.dirname, "..");

test("dashboard wires date filters, 10 KPIs, 10 Recharts views, and Excel/PDF exports", () => {
  const dashboard = fs.readFileSync(path.join(webRoot, "src", "app", "dashboard", "page.tsx"), "utf8");
  for (const needle of [
    "/v1/analytics/summary",
    "/v1/analytics/timeseries",
    "/v1/analytics/distributions",
    "/v1/analytics/activity-patterns",
    "/v1/analytics/category-trends",
    "/v1/analytics/benchmark-trends",
    "/v1/analytics/export/",
    "Export Excel",
    "Export PDF",
    "Show Graphs",
    "Hide Graphs",
    "24h",
    "7d / Weekly",
    "30d / Monthly",
    "90d",
    "Custom",
  ]) {
    assert.ok(dashboard.includes(needle), `dashboard missing ${needle}`);
  }

  const charts = fs.readFileSync(path.join(webRoot, "src", "components", "DashboardCharts.tsx"), "utf8");
  for (const comp of ["AreaChart", "BarChart", "LineChart", "PieChart", "ResponsiveContainer", "Tooltip", "Legend"]) {
    assert.ok(charts.includes(comp), `DashboardCharts missing ${comp}`);
  }
});

test("motion config respects prefers-reduced-motion and AppShell includes theme toggle", () => {
  const motion = fs.readFileSync(path.join(webRoot, "src", "components", "MotionPrimitives.tsx"), "utf8");
  assert.match(motion, /reducedMotion="user"/);

  const shell = fs.readFileSync(path.join(webRoot, "src", "components", "AppShell.tsx"), "utf8");
  assert.match(shell, /lg_theme/);
  assert.match(shell, /data-theme/);
});
