import networkx as nx
import pandas as pd

def build_graph(df: pd.DataFrame) -> nx.DiGraph:
    """Directed graph of who talked to whom, with connection and byte counts on the edges."""
    e = df.groupby(["src_ip", "dst_ip"]).agg(connections=("dst_port", "size"),
                                              bytes=("bytes_sent", "sum")).reset_index()
    return nx.from_pandas_edgelist(e, "src_ip", "dst_ip", ["connections", "bytes"], create_using=nx.DiGraph)

def fanout_by_window(df: pd.DataFrame, window: str) -> pd.DataFrame:
    """Out-degree of every source in every window, computed on that window's graph."""
    rows = []
    for w, part in df.groupby(df["timestamp"].dt.floor(window)):
        g = nx.from_pandas_edgelist(part.drop_duplicates(["src_ip", "dst_ip"]), "src_ip", "dst_ip",
                                    create_using=nx.DiGraph)
        rows += [(w, n, d) for n, d in g.out_degree() if d > 0]
    return pd.DataFrame(rows, columns=["window", "src_ip", "out_degree"])
