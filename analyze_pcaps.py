import pandas as pd
import numpy as np

SERVER_IP = "10.1.1.2"
SERVER_PORT = 80
ATTACK_IP = "10.1.1.3"
LEGIT_IP  = "10.1.1.4"

syn = pd.read_csv("syn_raw.csv")
fin = pd.read_csv("fin_raw.csv")

syn.rename(columns={"frame.time_epoch":"t_syn","ip.src":"client_ip","tcp.stream":"stream"}, inplace=True)
fin.rename(columns={"frame.time_epoch":"t_fin","tcp.stream":"stream"}, inplace=True)

syn_first = syn.sort_values(["stream","t_syn"]).groupby("stream", as_index=False).first()
fin_last  = fin.sort_values(["stream","t_fin"]).groupby("stream", as_index=False).last()

succ = pd.merge(syn_first, fin_last, on="stream", how="inner")
succ["duration_sec"] = succ["t_fin"] - succ["t_syn"]

dur_attack = succ[succ["client_ip"]==ATTACK_IP][["stream","duration_sec","client_ip"]]
dur_legit  = succ[succ["client_ip"]==LEGIT_IP ][["stream","duration_sec","client_ip"]]

dur_attack.to_csv("durations_attack.tsv", sep="\t", header=False, index=False)
dur_legit.to_csv("durations_legit.tsv",   sep="\t", header=False, index=False)

print(f"successful connections total: {len(succ)}")
print(f"attack durations rows: {len(dur_attack)}, legit durations rows: {len(dur_legit)}")

if len(dur_attack):
    print(f"avg_attack_sec {dur_attack['duration_sec'].mean():.6f}")
if len(dur_legit):
    print(f"avg_legit_sec  {dur_legit['duration_sec'].mean():.6f}")

succ_flags = succ[["stream"]].copy()
succ_flags["success"] = 1

streams = syn_first[["stream","client_ip","t_syn"]].merge(succ_flags, on="stream", how="left")
streams["success"] = streams["success"].fillna(0).astype(int)

t0 = streams["t_syn"].min()
streams["t_rel_sec"] = (streams["t_syn"] - t0).astype(int)

def bucket_counts(df, success_val, ip):
    sub = df[(df["success"]==success_val) & (df["client_ip"]==ip)]
    return sub.groupby("t_rel_sec").size().rename(f"{'succ' if success_val==1 else 'unsucc'}_{'att' if ip==ATTACK_IP else 'legit'}")

succ_att   = bucket_counts(streams, 1, ATTACK_IP)
succ_legit = bucket_counts(streams, 1, LEGIT_IP)
uns_att    = bucket_counts(streams, 0, ATTACK_IP)
uns_legit  = bucket_counts(streams, 0, LEGIT_IP)

per_sec = pd.concat([succ_att, succ_legit, uns_att, uns_legit], axis=1).fillna(0).astype(int).reset_index()
per_sec = per_sec.rename(columns={"t_rel_sec":"t_rel_sec",
                                  "succ_att":"succ_att",
                                  "succ_legit":"succ_legit",
                                  "unsucc_att":"unsucc_att",
                                  "unsucc_legit":"unsucc_legit"})

per_sec.to_csv("per_sec_counts_rel.csv", index=False)

