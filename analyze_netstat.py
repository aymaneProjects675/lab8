import pandas as pd
import matplotlib.pyplot as plt

raw = []
with open("netstat_legit.log","r") as f:
    lines = [ln.strip() for ln in f if ln.strip()!=""]
for i in range(0, len(lines), 2):
    t = int(lines[i])
    c = int(lines[i+1]) if i+1 < len(lines) else 0
    raw.append((t,c))

df = pd.DataFrame(raw, columns=["timestamp","syn_recv"]).sort_values("timestamp").reset_index(drop=True)

t0 = df["timestamp"].iloc[0]
df["t_rel_sec"] = df["timestamp"] - t0

df[["timestamp","t_rel_sec","syn_recv"]].to_csv("netstat_legit_converted.csv", index=False)

before = df[(df["t_rel_sec"]>=0) & (df["t_rel_sec"]<60)]["syn_recv"].mean()
during = df[(df["t_rel_sec"]>=60) & (df["t_rel_sec"]<180)]["syn_recv"].mean()
print(f"before_avg {before:.3f}")
print(f"during_avg {during:.3f}")

plt.figure(figsize=(11,4))
plt.scatter(df["t_rel_sec"], df["syn_recv"], s=12, alpha=0.7, label="per-second")

roll = df.set_index("t_rel_sec")["syn_recv"].rolling(5, min_periods=1).mean()
plt.plot(roll.index, roll.values, linewidth=2, label="5s avg")

ax = plt.gca()
ax.spines["top"].set_visible(False)
ax.spines["right"].set_visible(False)

plt.title("SYN_RECV sockets per second (legit)")
plt.xlabel("Time since start (s)")
plt.ylabel("SYN_RECV count")
plt.legend(frameon=False)
plt.tight_layout()
plt.savefig("synrecv.png", dpi=150)

