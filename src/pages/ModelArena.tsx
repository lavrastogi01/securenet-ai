import Header from "@/components/Header";
import { useEffect, useState, useCallback } from "react";
import { RefreshCw, Cpu, Zap, ShieldAlert, CheckCircle2, AlertTriangle, Trophy, Award } from "lucide-react";
import {
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ResponsiveContainer,
  Legend,
} from "recharts";
import { fetchArena, type ArenaResponse } from "@/services/api";

const ModelArena = () => {
  const [data, setData] = useState<ArenaResponse | null>(null);
  const [loading, setLoading] = useState(true);

  const loadArena = useCallback(async () => {
    setLoading(true);
    const res = await fetchArena();
    if (res) setData(res);
    setLoading(false);
  }, []);

  useEffect(() => {
    loadArena();
  }, [loadArena]);

  const chartData =
    data?.models.map((m) => ({
      name: m.name,
      Accuracy: m.accuracy_pct,
      Score: m.overall_score,
    })) || [];

  return (
    <div>
      <Header
        title="Multi-Model AI Arena"
        badge="LIVE"
        actions={
          <button
            onClick={loadArena}
            disabled={loading}
            className="inline-flex items-center gap-2 px-4 py-1.5 rounded-lg bg-primary text-primary-foreground text-sm font-medium hover:bg-primary/90 transition disabled:opacity-50"
          >
            <RefreshCw className={`w-4 h-4 ${loading ? "animate-spin" : ""}`} />
            Run Live Benchmark
          </button>
        }
      />

      <div className="p-6 space-y-6">
        <div>
          <h1 className="page-title">6-Model AI Arena (3 ML + 3 DL)</h1>
          <p className="page-subtitle max-w-3xl">
            Live side-by-side benchmark comparing ResNet-1D, 1D-CNN + BiLSTM, and Tabular Transformer
            against XGBoost, HistGradientBoosting, and Isolation Forest (Zero-Day Anomaly Detector).
          </p>
        </div>

        {/* Automatic Best-Model Verdict Banner */}
        {data?.verdict && (
          <div className="bg-primary/10 border border-primary/30 rounded-xl p-6 flex flex-col lg:flex-row lg:items-center lg:justify-between gap-6 cyber-border">
            <div className="flex items-start gap-4">
              <div className="p-3 rounded-xl bg-primary/20 text-primary shrink-0">
                <Trophy className="w-6 h-6" />
              </div>
              <div>
                <div className="flex items-center gap-2.5">
                  <span className="text-xs font-semibold uppercase tracking-wider text-primary">
                    Recommended Champion
                  </span>
                  <span className="px-2.5 py-0.5 rounded-full text-xs font-bold bg-primary text-primary-foreground">
                    Score {data.verdict.best_overall_score}
                  </span>
                </div>
                <h2 className="text-xl font-bold text-foreground mt-1">
                  {data.verdict.best_overall}
                </h2>
                <p className="text-xs text-muted-foreground mt-1">{data.verdict.reason}</p>
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs shrink-0">
              <div className="bg-card/90 border border-border rounded-lg px-4 py-3">
                <span className="text-muted-foreground block mb-0.5">Best Accuracy</span>
                <span className="font-semibold text-foreground">{data.verdict.best_accuracy}</span>
              </div>
              <div className="bg-card/90 border border-border rounded-lg px-4 py-3">
                <span className="text-muted-foreground block mb-0.5">Fastest Inference</span>
                <span className="font-semibold text-foreground">{data.verdict.fastest}</span>
              </div>
              <div className="bg-card/90 border border-border rounded-lg px-4 py-3">
                <span className="text-muted-foreground block mb-0.5">Top Deep Learning</span>
                <span className="font-semibold text-foreground">{data.verdict.best_dl}</span>
              </div>
            </div>
          </div>
        )}

        {/* 6-Model Leaderboard Cards */}
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-5">
          {data?.models.map((m) => {
            const isWinner = data.verdict?.best_overall === m.name;
            return (
              <div
                key={m.key}
                className={`section-card flex flex-col justify-between transition ${
                  isWinner ? "border-primary cyber-border" : ""
                }`}
              >
                <div className="flex items-start justify-between gap-3">
                  <div>
                    <div className="flex items-center gap-2">
                      <span
                        className={`px-2 py-0.5 rounded text-[10px] font-bold uppercase ${
                          m.category === "DL"
                            ? "bg-purple-500/15 text-purple-400"
                            : "bg-sky-500/15 text-sky-400"
                        }`}
                      >
                        {m.category}
                      </span>
                      <span className="text-xs font-medium text-muted-foreground">{m.family}</span>
                    </div>
                    <h2 className="text-base font-bold text-foreground mt-1.5 flex items-center gap-1.5">
                      {m.name}
                      {isWinner && <Award className="w-4 h-4 text-primary" />}
                    </h2>
                    <p className="text-xs text-muted-foreground mt-0.5">{m.role}</p>
                  </div>
                  <span
                    className={`px-2.5 py-0.5 rounded-full text-[11px] font-medium shrink-0 ${
                      m.status === "loaded"
                        ? "bg-emerald-500/15 text-emerald-400"
                        : "bg-amber-500/15 text-amber-400"
                    }`}
                  >
                    {m.status}
                  </span>
                </div>

                <div className="grid grid-cols-3 gap-3 mt-5 pt-4 border-t border-border/60">
                  <div>
                    <div className="flex items-center gap-1 text-[11px] text-muted-foreground">
                      <Cpu className="w-3.5 h-3.5 text-primary" />
                      Accuracy
                    </div>
                    <p className="text-lg font-bold text-foreground mt-1">{m.accuracy_pct}%</p>
                  </div>
                  <div>
                    <div className="flex items-center gap-1 text-[11px] text-muted-foreground">
                      <Zap className="w-3.5 h-3.5 text-amber-400" />
                      Latency
                    </div>
                    <p className="text-lg font-bold text-foreground mt-1">{m.avg_latency_ms}ms</p>
                  </div>
                  <div>
                    <div className="text-[11px] text-muted-foreground">Overall</div>
                    <p className="text-lg font-bold text-primary mt-1">{m.overall_score}</p>
                  </div>
                </div>
              </div>
            );
          })}
        </div>

        {/* Benchmark Chart + Consensus Summary */}
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
          <div className="lg:col-span-2 section-card">
            <h3 className="text-sm font-semibold text-foreground mb-4">
              6-Model Accuracy (%) vs Overall Score
            </h3>
            <div className="h-64">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={chartData}>
                  <CartesianGrid strokeDasharray="3 3" stroke="hsl(var(--border))" />
                  <XAxis dataKey="name" stroke="hsl(var(--muted-foreground))" fontSize={11} />
                  <YAxis stroke="hsl(var(--muted-foreground))" fontSize={12} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: "hsl(var(--card))",
                      borderColor: "hsl(var(--border))",
                      color: "hsl(var(--foreground))",
                    }}
                  />
                  <Legend />
                  <Bar dataKey="Accuracy" fill="hsl(var(--primary))" radius={[4, 4, 0, 0]} />
                  <Bar dataKey="Score" fill="#10b981" radius={[4, 4, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>

          <div className="section-card flex flex-col justify-center items-center text-center">
            <ShieldAlert className="w-10 h-10 text-primary mb-3" />
            <p className="text-xs uppercase tracking-wider text-muted-foreground">
              5-Model Supervised Consensus
            </p>
            <p className="text-4xl font-extrabold text-foreground mt-2">
              {data ? `${data.agreement_rate_pct}%` : "—"}
            </p>
            <p className="text-xs text-muted-foreground mt-2 max-w-xs leading-relaxed">
              Percentage of {data?.sample_size ?? 0} flows where 4+ supervised models agreed. Isolation Forest escalates hidden anomalies as Potential Zero-Day.
            </p>
          </div>
        </div>

        {/* Side-by-Side 6-Model Inference Table */}
        <div className="section-card !p-0 overflow-hidden">
          <div className="px-6 py-4 border-b border-border flex items-center justify-between">
            <h3 className="text-sm font-semibold text-foreground">
              Live 6-Model Side-by-Side Flow Evaluation
            </h3>
            <span className="text-xs text-muted-foreground">
              Showing {data?.comparisons.length ?? 0} evaluated flows
            </span>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-xs text-left">
              <thead className="bg-secondary/40 uppercase text-muted-foreground">
                <tr>
                  <th className="px-4 py-3.5">Truth</th>
                  <th className="px-4 py-3.5">ResNet-1D</th>
                  <th className="px-4 py-3.5">CNN-BiLSTM</th>
                  <th className="px-4 py-3.5">Transformer</th>
                  <th className="px-4 py-3.5">XGBoost</th>
                  <th className="px-4 py-3.5">HistGB</th>
                  <th className="px-4 py-3.5">IsoForest</th>
                  <th className="px-4 py-3.5">Smart Verdict</th>
                  <th className="px-4 py-3.5">Consensus</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border/50">
                {data?.comparisons.map((row) => (
                  <tr key={row.id} className="hover:bg-secondary/20 transition">
                    <td className="px-4 py-3 font-semibold text-foreground">{row.ground_truth}</td>
                    <td className="px-4 py-3">{row.resnet.label} <span className="text-muted-foreground">({row.resnet.confidence}%)</span></td>
                    <td className="px-4 py-3">{row.cnnbilstm.label} <span className="text-muted-foreground">({row.cnnbilstm.confidence}%)</span></td>
                    <td className="px-4 py-3">{row.transformer.label} <span className="text-muted-foreground">({row.transformer.confidence}%)</span></td>
                    <td className="px-4 py-3">{row.xgboost.label} <span className="text-muted-foreground">({row.xgboost.confidence}%)</span></td>
                    <td className="px-4 py-3">{row.hgb.label} <span className="text-muted-foreground">({row.hgb.confidence}%)</span></td>
                    <td className="px-4 py-3">
                      <span className={row.iforest.label === "Anomaly" ? "text-amber-400 font-medium" : "text-emerald-400"}>
                        {row.iforest.label}
                      </span>
                    </td>
                    <td className="px-4 py-3 font-semibold">
                      <span className={row.smart_verdict === "Potential Zero-Day" ? "text-amber-400" : "text-primary"}>
                        {row.smart_verdict}
                      </span>
                    </td>
                    <td className="px-4 py-3">
                      {row.consensus === "AGREE" ? (
                        <span className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full bg-emerald-500/15 text-emerald-400">
                          <CheckCircle2 className="w-3 h-3" /> AGREE
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full bg-rose-500/15 text-rose-400">
                          <AlertTriangle className="w-3 h-3" /> DISAGREE
                        </span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </div>
  );
};

export default ModelArena;
