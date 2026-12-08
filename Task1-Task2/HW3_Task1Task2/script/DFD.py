#!/usr/bin/env python3
"""
DFD - figures for Task 1, generated from the LOADER model.

Outputs (in --out, default output/):
  dfd_level1.png / .svg / .pdf   DFD Level 1 (matplotlib): processes (one per host), data stores (one per
                                 data asset), external entities, the 10 declared data flows, one trust
                                 boundary per zone. Element positions are computed from the model; the
                                 ZONE_GRID / HOST_HINTS tables only choose where zones sit and the order of
                                 hosts inside a zone, so that flow arrows do not cross cards.
  connectivity_graph.dot / .png  firewall rules FW01-FW28 aggregated at zone level (permissions, NOT data
                                 flows), drawn with Graphviz neato
  reachability_matrix.png        host-level one-hop reachability (permission vs. exposed service)

The DFD Level 0 is drawn by hand (output/dfd_level0.drawio) and is not produced here.
Requires matplotlib, and Graphviz (neato) on PATH for the rule graph.

Usage: python script/DFD.py [--strict] [--intra-zone allow] [--out DIR]
"""
from __future__ import annotations

import argparse
import html
import shutil
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import LOADER  # noqa: E402
from LOADER import INTERNET, node_sort_key  # noqa: E402

# palette (dataviz reference instance)
INK, INK2 = "#191919", "#666666"
BOUNDARY = "#dc3c3d"            # trust boundaries: red dashed (STRIDE/TMT convention)
UNTRUSTED_FILL, TRUSTED_FILL, EXTERNAL_FILL = "#fdeceb", "#eef4fb", "#f9f9f9"
FLOW = "#1757ac"
ADDED = "#9c9c9c"

ZONE_TITLES = {"internet": "Internet", "dmz": "DMZ", "corp-lan": "Corporate LAN",
               "server-lan": "Server LAN", "db-zone": "Database zone", "dev-lan": "Development LAN",
               "mgmt": "Management"}


def _e(text) -> str:
    return html.escape(str(text), quote=True)


def _zone_label(model, zid) -> str:
    z = model.zones[zid]
    trust = "external, untrusted" if z["external"] else ("trusted" if z["trusted"] else "untrusted")
    return (f'<<B>{_e(ZONE_TITLES.get(zid, zid))}</B>  <FONT POINT-SIZE="9" COLOR="{INK2}">'
            f'zone {_e(zid)} - {trust} - trust boundary</FONT>>')


def _zone_style(model, zid) -> str:
    z = model.zones[zid]
    fill = EXTERNAL_FILL if z["external"] else (TRUSTED_FILL if z["trusted"] else UNTRUSTED_FILL)
    return (f'style="dashed,rounded,filled"; color="{BOUNDARY}"; penwidth=2.2; '
            f'fillcolor="{fill}"; fontname="Helvetica"; fontsize=13; labeljust=l; margin=14;')


# --------------------------------------------------------------------------- #
# DFD Level 1 (matplotlib, positions computed from the model)                  #
# --------------------------------------------------------------------------- #
# Presentation hints only: which grid cell each zone occupies and the preferred order
# of hosts inside a zone (None = empty cell, used to keep flow arrows clear of cards).
# Hosts or zones missing from the hints are placed automatically.
ZONE_GRID = {"internet": (0, 0), "dmz": (0, 1), "server-lan": (0, 2), "db-zone": (0, 3),
             "corp-lan": (1, 1), "dev-lan": (1, 2), "mgmt": (1, 3)}
LEGEND_CELL = (1, 0)
HOST_HINTS = {
    "dmz": [["H01", None], ["H04", "H03"], ["H05", "H06"], ["H02", None]],
    "server-lan": [["H17", None], ["H13", "H18"], ["H14", "H16"], ["H15", "H19"]],
    "db-zone": [["H20"], ["H21"], ["H22"]],
    "corp-lan": [["H07", "H08"], ["H09", "H10"], ["H11", "H12"]],
    "dev-lan": [["H23", "H24"], ["H25", None]],
    "mgmt": [["H27"], ["H26"]],
}
CW, EW, EH = 2.05, 1.95, 0.66        # card width, ellipse width/height (inches)
SH, SG = 0.23, 0.07                  # store height, gap between stores
ROW_GAP, COL_GAP = 0.20, 0.26
ZPAD_X, ZPAD_TOP, ZPAD_BOTTOM = 0.22, 0.50, 0.20
CELL_GAP_X, CELL_GAP_Y = 1.05, 0.95
EE_W, EE_H = 1.55, 0.50


def _zone_rows(model, zid):
    hosts = sorted(model.zones[zid]["hosts"], key=node_sort_key)
    rows = [list(r) for r in HOST_HINTS.get(zid, [])]
    placed = {h for r in rows for h in r if h}
    rows = [[h if (h is None or h in model.hosts and model.hosts[h]["zone"] == zid) else None
             for h in r] for r in rows]
    ncols = max((len(r) for r in rows), default=2 if len(hosts) > 3 else 1)
    rest = [h for h in hosts if h not in placed]
    for k in range(0, len(rest), ncols):
        rows.append(rest[k:k + ncols])
    return rows, ncols


def _card_height(model, hid):
    n = len(model.hosts[hid]["data_assets"])
    return EH + (0.10 + n * (SH + SG) if n else 0.0) + 0.10


def dfd_level1_figure(model, out_base: Path) -> list[Path]:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from matplotlib.patches import Ellipse, FancyArrowPatch, FancyBboxPatch, Rectangle

    # ---- zone sizes ------------------------------------------------------- #
    zone_info = {}
    grid = dict(ZONE_GRID)
    extra_row = max(r for r, _ in grid.values()) + 1
    for k, zid in enumerate(z for z in model.zones if z not in grid):
        grid[zid] = (extra_row, k)
    for zid in model.zones:
        if model.zones[zid]["external"]:
            n = max(1, len(model.external_entities))
            zone_info[zid] = {"w": EE_W + 2 * ZPAD_X, "h": ZPAD_TOP + n * (EE_H + 0.35) + ZPAD_BOTTOM}
            continue
        rows, ncols = _zone_rows(model, zid)
        heights = [max((_card_height(model, h) for h in r if h), default=EH) for r in rows]
        zone_info[zid] = {"rows": rows, "ncols": ncols, "row_h": heights,
                          "w": ncols * CW + (ncols - 1) * COL_GAP + 2 * ZPAD_X,
                          "h": ZPAD_TOP + sum(heights) + (len(heights) - 1) * ROW_GAP + ZPAD_BOTTOM}
    n_rows = max(r for r, _ in grid.values()) + 1
    n_cols = max(c for _, c in list(grid.values()) + [LEGEND_CELL]) + 1
    col_w = [0.0] * n_cols
    row_h = [0.0] * n_rows
    for zid, (r, c) in grid.items():
        col_w[c] = max(col_w[c], zone_info[zid]["w"])
        row_h[r] = max(row_h[r], zone_info[zid]["h"])
    col_w[LEGEND_CELL[1]] = max(col_w[LEGEND_CELL[1]], 2.6)
    row_h[LEGEND_CELL[0]] = max(row_h[LEGEND_CELL[0]], 3.4)

    margin, title_h = 0.35, 0.95
    W = 2 * margin + sum(col_w) + CELL_GAP_X * (n_cols - 1)
    H = 2 * margin + title_h + sum(row_h) + CELL_GAP_Y * (n_rows - 1)
    fig = plt.figure(figsize=(W, H), dpi=200)
    ax = fig.add_axes([0, 0, 1, 1])
    ax.set_xlim(0, W)
    ax.set_ylim(0, H)
    ax.axis("off")
    Y = lambda y_top: H - y_top  # noqa: E731  (layout is computed top-down)

    def cell_origin(r, c):
        x = margin + sum(col_w[:c]) + CELL_GAP_X * c
        y = margin + title_h + sum(row_h[:r]) + CELL_GAP_Y * r
        return x, y

    ax.text(margin, Y(margin + 0.22), "ACME Retail Ltd - DFD Level 1", fontsize=17, fontweight="bold",
            color=INK, va="center")
    ax.text(margin, Y(margin + 0.62),
            f"Generated automatically by script/DFD.py from {model.model_version}. "
            f"{len(model.hosts)} processes (one per host), "
            f"{sum(len(h['data_assets']) for h in model.hosts.values())} data stores, "
            f"{len(model.external_entities)} external entities, {len(model.flows)} declared data flows, "
            f"{len(model.zones)} trust boundaries.", fontsize=9.5, color=INK2, va="center")

    anchors = {}  # node id -> (cx, cy, half_w, half_h) in plot coordinates

    # ---- zones ------------------------------------------------------------ #
    for zid, (r, c) in grid.items():
        x0, y0 = cell_origin(r, c)
        w, h = col_w[c], row_h[r]
        z = model.zones[zid]
        fill = EXTERNAL_FILL if z["external"] else (TRUSTED_FILL if z["trusted"] else UNTRUSTED_FILL)
        ax.add_patch(FancyBboxPatch((x0, Y(y0 + h)), w, h, boxstyle="round,pad=0,rounding_size=0.12",
                                    linewidth=1.8, linestyle=(0, (5, 3)), edgecolor=BOUNDARY,
                                    facecolor=fill, zorder=1))
        trust = "external, trusted=false" if z["external"] else f"trusted={'true' if z['trusted'] else 'false'}"
        ax.text(x0 + 0.14, Y(y0 + 0.2), ZONE_TITLES.get(zid, zid), fontsize=11, fontweight="bold",
                color=INK, va="center", zorder=5)
        ax.text(x0 + 0.14, Y(y0 + 0.39), f"zone {zid} - {trust} - trust boundary", fontsize=7.5,
                color=INK2, va="center", zorder=5)
        if z["external"]:
            continue
        info = zone_info[zid]
        ytop = y0 + ZPAD_TOP
        for rr, row in enumerate(info["rows"]):
            for cc, hid in enumerate(row):
                if hid is None:
                    continue
                cx_left = x0 + ZPAD_X + cc * (CW + COL_GAP)
                _draw_card(ax, model, hid, cx_left, ytop, Y, anchors, Ellipse, Rectangle)
            ytop += info["row_h"][rr] + ROW_GAP

    # ---- external entities, aligned with the host they talk to ------------ #
    ext = model.external_zone
    if ext in grid:
        r, c = grid[ext]
        x0, y0 = cell_origin(r, c)
        used = []
        for ee in model.external_entities.values():
            targets = [model.flows[f]["dst"] if model.flows[f]["src"] == ee["id"] else model.flows[f]["src"]
                       for f in ee["flows"]]
            ty = anchors[targets[0]][1] if targets and targets[0] in anchors else Y(y0 + ZPAD_TOP + 0.5)
            while any(abs(ty - u) < EE_H + 0.12 for u in used):
                ty -= EE_H + 0.15
            used.append(ty)
            cx = x0 + col_w[c] / 2
            ax.add_patch(Rectangle((cx - EE_W / 2, ty - EE_H / 2), EE_W, EE_H, linewidth=1.8,
                                   edgecolor=INK, facecolor="#ffffff", zorder=4))
            ax.text(cx, ty + 0.07, ee["id"], ha="center", va="center", fontsize=9, fontweight="bold",
                    color=INK, zorder=5)
            ax.text(cx, ty - 0.12, "external entity", ha="center", va="center", fontsize=7, color=INK2,
                    zorder=5)
            anchors[ee["id"]] = (cx, ty, EE_W / 2, EE_H / 2, "box")

    # ---- data flows ------------------------------------------------------- #
    placed_labels = []
    for f in model.flows.values():
        if f["src"] not in anchors or f["dst"] not in anchors:
            continue
        sx, sy, sw, sh, _ = anchors[f["src"]]
        dx_, dy_, dw, dh, _ = anchors[f["dst"]]
        horizontal = abs(dx_ - sx) > max(sw, dw) + 0.3
        if horizontal:
            p0 = (sx + sw if dx_ > sx else sx - sw, sy)
            p1 = (dx_ - dw if dx_ > sx else dx_ + dw, dy_)
        else:
            p0 = (sx, sy - sh if dy_ < sy else sy + sh)
            p1 = (dx_, dy_ + dh if dy_ < sy else dy_ - dh)
        rad = 0.3 if (horizontal and abs(p1[1] - p0[1]) > 1.5 and p1[0] > p0[0] and p1[1] < p0[1]) else 0.0
        ax.add_patch(FancyArrowPatch(p0, p1, connectionstyle=f"arc3,rad={rad}",
                                     arrowstyle="-|>,head_length=0.55,head_width=0.28",
                                     mutation_scale=14, color=FLOW, linewidth=1.9, zorder=6,
                                     shrinkA=0, shrinkB=1))
        star = "*" if f.get("service_inferred") else ""
        text = f"{f['id']} {f['protocol']}{star}\n{f['data']}"
        lw, lh = 0.075 * max(len(t) for t in text.split("\n")) + 0.12, 0.36
        for t in (0.5, 0.38, 0.62, 0.3, 0.7, 0.24, 0.78):
            bx = (1 - t) ** 2 * p0[0] + t ** 2 * p1[0] + 2 * (1 - t) * t * ((p0[0] + p1[0]) / 2 + rad * (p1[1] - p0[1]))
            by = (1 - t) ** 2 * p0[1] + t ** 2 * p1[1] + 2 * (1 - t) * t * ((p0[1] + p1[1]) / 2 - rad * (p1[0] - p0[0]))
            box = (bx - lw / 2, by - lh / 2, bx + lw / 2, by + lh / 2)
            if not any(box[0] < q[2] and q[0] < box[2] and box[1] < q[3] and q[1] < box[3]
                       for q in placed_labels):
                break
        placed_labels.append(box)
        ax.text(bx, by, text, ha="center", va="center", fontsize=7.6, color=FLOW, zorder=8,
                fontweight="bold", linespacing=1.05,
                bbox=dict(boxstyle="round,pad=0.18", facecolor="#ffffff", edgecolor=FLOW,
                          linewidth=0.6, alpha=0.95))

    # ---- legend ----------------------------------------------------------- #
    lx, ly = cell_origin(*LEGEND_CELL)
    lw_, lh_ = col_w[LEGEND_CELL[1]], row_h[LEGEND_CELL[0]]
    ax.add_patch(FancyBboxPatch((lx, Y(ly + lh_)), lw_, lh_, boxstyle="round,pad=0,rounding_size=0.1",
                                linewidth=0.9, edgecolor="#c2c2c2", facecolor="#ffffff", zorder=1))
    ax.text(lx + 0.15, Y(ly + 0.22), "Legend (DFD notation)", fontsize=10, fontweight="bold", color=INK,
            va="center")
    yy = ly + 0.55
    ax.add_patch(Rectangle((lx + 0.15, Y(yy + 0.16)), 0.62, 0.32, linewidth=1.6, edgecolor=INK,
                           facecolor="#ffffff"))
    ax.text(lx + 0.92, Y(yy), "external entity", fontsize=8, va="center", color=INK)
    yy += 0.47
    ax.add_patch(Ellipse((lx + 0.46, Y(yy)), 0.62, 0.32, linewidth=1.1, edgecolor=INK, facecolor="#ffffff"))
    ax.text(lx + 0.92, Y(yy), "process (one per host)", fontsize=8, va="center", color=INK)
    yy += 0.42
    _draw_store(ax, lx + 0.15, Y(yy), 0.62, SH, "Hxx", "", Rectangle, small=True)
    ax.text(lx + 0.92, Y(yy), "data store (data asset)", fontsize=8, va="center", color=INK)
    yy += 0.42
    ax.add_patch(FancyArrowPatch((lx + 0.15, Y(yy)), (lx + 0.8, Y(yy)),
                                 arrowstyle="-|>,head_length=0.55,head_width=0.28", mutation_scale=14,
                                 color=FLOW, linewidth=1.9))
    ax.text(lx + 0.92, Y(yy), "declared data flow (Fn)", fontsize=8, va="center", color=INK)
    yy += 0.38
    ax.plot([lx + 0.15, lx + 0.8], [Y(yy), Y(yy)], linestyle=(0, (3, 2)), color=ADDED, linewidth=1.1)
    ax.text(lx + 0.92, Y(yy), "added link: host uses\nits own data store", fontsize=8, va="center",
            color=INK, linespacing=1.0)
    yy += 0.5
    ax.add_patch(FancyBboxPatch((lx + 0.15, Y(yy + 0.16)), 0.62, 0.32, boxstyle="round,pad=0,rounding_size=0.05",
                                linewidth=1.5, linestyle=(0, (4, 2)), edgecolor=BOUNDARY,
                                facecolor=UNTRUSTED_FILL))
    ax.text(lx + 0.92, Y(yy), "trust boundary (zone),\nred fill trusted=false", fontsize=8, va="center",
            color=INK, linespacing=1.0)
    yy += 0.45
    ax.text(lx + 0.15, Y(yy + 0.12),
            "* SSH on H20, H21, H22 inferred (A1)\nFirewall permissions are not data\nflows: see "
            "connectivity_graph.png", fontsize=7.2, va="center", color=INK2, linespacing=1.15)

    out_base.parent.mkdir(parents=True, exist_ok=True)
    written = []
    for ext_ in ("png", "svg", "pdf"):
        target = out_base.with_suffix(f".{ext_}")
        fig.savefig(target, facecolor="#ffffff", dpi=200 if ext_ == "png" else None)
        written.append(target)
    plt.close(fig)
    return written


def _draw_store(ax, x_left, y_mid, width, height, host_id, asset, Rectangle, small=False):
    top, bottom = y_mid + height / 2, y_mid - height / 2
    idw = 0.32 if not small else 0.2
    ax.add_patch(Rectangle((x_left, bottom), width + 0.3, height, linewidth=0, facecolor="#ffffff", zorder=3))
    ax.plot([x_left, x_left + width + 0.3], [top, top], color=INK, linewidth=0.9, zorder=4)
    ax.plot([x_left, x_left + width + 0.3], [bottom, bottom], color=INK, linewidth=0.9, zorder=4)
    ax.plot([x_left, x_left], [bottom, top], color=INK, linewidth=0.9, zorder=4)
    ax.plot([x_left + idw, x_left + idw], [bottom, top], color=INK, linewidth=0.6, zorder=4)
    ax.text(x_left + idw / 2, y_mid, host_id, ha="center", va="center", fontsize=5.6, color=INK2, zorder=5)
    if asset:
        ax.text(x_left + idw + 0.06, y_mid, asset, ha="left", va="center",
                fontsize=7.4 if len(asset) <= 22 else 6.3, color=INK, zorder=5)


def _draw_card(ax, model, hid, x_left, y_top, Y, anchors, Ellipse, Rectangle):
    h = model.hosts[hid]
    cx, cy = x_left + CW / 2, Y(y_top + EH / 2 + 0.02)
    ax.add_patch(Ellipse((cx, cy), EW, EH, linewidth=1.2, edgecolor=INK, facecolor="#ffffff", zorder=4))
    net = [f"{s['name']}:{s['port']}{'*' if s['inferred'] else ''}" for s in h["services"] if s["scope"] == "network"]
    local = [s["name"] for s in h["services"] if s["scope"] == "local"]
    svc = "  ".join(net) if net else "no network service"
    ax.text(cx, cy + 0.15, f"{hid} {h['name']}", ha="center", va="center", fontsize=8.8, fontweight="bold",
            color=INK, zorder=5)
    ax.text(cx, cy - 0.02, svc, ha="center", va="center", fontsize=6.4 if len(svc) > 24 else 7.0,
            color=INK, zorder=5)
    sub = f"criticality {h['criticality']}" + (f" - local: {', '.join(local)}" if local else "")
    ax.text(cx, cy - 0.17, sub, ha="center", va="center", fontsize=6.3, color=INK2, zorder=5)
    anchors[hid] = (cx, cy, EW / 2, EH / 2, "ellipse")
    stores = h["data_assets"]
    if not stores:
        return
    spine_x = x_left + 0.2
    rel = (spine_x - cx) / (EW / 2)
    start_y = cy - (EH / 2) * (max(0.0, 1 - rel * rel)) ** 0.5
    y = Y(y_top + EH + 0.10)
    last_mid = None
    for d in stores:
        y_mid = y - SH / 2 - 0.02
        _draw_store(ax, x_left + 0.36, y_mid, CW - 0.72, SH, hid, d["name"], Rectangle)
        ax.plot([spine_x, x_left + 0.36], [y_mid, y_mid], linestyle=(0, (3, 2)), color=ADDED,
                linewidth=1.0, zorder=3)
        last_mid = y_mid
        y -= SH + SG
    ax.plot([spine_x, spine_x], [start_y, last_mid], linestyle=(0, (3, 2)), color=ADDED, linewidth=1.0,
            zorder=3)


def connectivity_dot(model) -> str:
    """Zone-level rule graph: one arrow per (source zone, destination zone), labelled with the
    firewall rules FW01-FW28 it aggregates. Permissions, NOT data flows."""
    pos = {"internet": (0, 4.8), "dmz": (4.8, 4.8), "server-lan": (10.6, 4.8), "db-zone": (16.2, 4.8),
           "corp-lan": (4.8, 0), "dev-lan": (10.6, -0.9), "mgmt": (16.2, 0)}
    extra = [z for z in model.zones if z not in pos]
    for k, z in enumerate(extra):
        pos[z] = (k * 4.0, -3.5)
    rank_color = {0: "#dc3c3d", 1: "#f18a59", 2: "#257de0", 3: "#666666"}
    title = (f'<<FONT POINT-SIZE="20"><B>Firewall rule graph, zone level (FW01-FW28)</B></FONT><BR/>'
             f'<FONT POINT-SIZE="12" COLOR="{INK2}">permissions, not data flows; default deny for everything '
             f'else (A2); arrow colour = trust of the source zone: red internet, orange untrusted DMZ, '
             f'blue trusted user zones, grey trusted infrastructure</FONT>>')
    L = ["digraph FW {",
         f'  graph [splines=true, overlap=false, outputorder=edgesfirst, pad=0.5, sep="+12", '
         f'fontname="Helvetica", label={title}, labelloc=t];',
         f'  node [fontname="Helvetica", fontsize=13, shape=box, style="rounded,filled,dashed", '
         f'color="{BOUNDARY}", penwidth=2.2, width=2.6, height=1.0, fixedsize=false, margin="0.25,0.12"];',
         '  edge [fontname="Helvetica", fontsize=10, penwidth=1.8, arrowsize=0.9];']
    for zid, z in model.zones.items():
        fill = EXTERNAL_FILL if z["external"] else (TRUSTED_FILL if z["trusted"] else UNTRUSTED_FILL)
        trust = "external, untrusted" if z["external"] else ("trusted" if z["trusted"] else "untrusted")
        hosts = sorted(z["hosts"], key=node_sort_key)
        members = f"{hosts[0]}-{hosts[-1]}" if len(hosts) > 1 else (hosts[0] if hosts else "no hosts")
        intra = [r for r in model.rules if r["src_zone"] == zid and r["dst_zone"] == zid]
        intra_txt = "".join(
            f'<BR/><FONT POINT-SIZE="10" COLOR="{INK}"><B>{r["rule_id"]}</B> intra-zone '
            f'{r["src_host"]}&#8594;{r["dst_host"]} :{_e(",".join(map(str, r["ports"])))}</FONT>' for r in intra)
        x, y = pos[zid]
        L.append(f'  "{zid}" [pos="{x * 72:.0f},{y * 72:.0f}!", fillcolor="{fill}", '
                 f'label=<<B>{_e(ZONE_TITLES.get(zid, zid))}</B><BR/><FONT POINT-SIZE="10" COLOR="{INK2}">'
                 f'{_e(zid)} - {trust} - {_e(members)}</FONT>{intra_txt}>];')
    agg = {}
    for r in model.rules:
        agg.setdefault((r["src_zone"], r["dst_zone"]), []).append(r)
    for (sz, dz), rules in agg.items():
        lines = []
        for r in rules:
            sh = "" if r["src_host"] == "*" else r["src_host"]
            dh = "" if r["dst_host"] == "*" else r["dst_host"]
            ends = f"{sh or '*'}&#8594;{dh or '*'}"
            lines.append(f'<B>{r["rule_id"]}</B> {ends} :{_e(",".join(map(str, r["ports"])))}')
        col = rank_color[model.zones[sz]["trust_rank"]]
        label = "<" + "<BR/>".join(lines) + ">"
        if sz == dz:
            continue  # intra-zone rules are listed inside the zone box
        L.append(f'  "{sz}" -> "{dz}" [color="{col}", label={label}];')
    L.append("}")
    return "\n".join(L)


def _render(dot_src: str, out_base: Path, formats=("png", "svg"), dpi=150, engine="dot") -> list[Path]:
    if shutil.which(engine) is None:
        raise RuntimeError(f"Graphviz '{engine}' not found on PATH (install graphviz)")
    out_base.with_suffix(".dot").write_text(dot_src, encoding="utf-8")
    written = [out_base.with_suffix(".dot")]
    for fmt in formats:
        target = out_base.with_suffix(f".{fmt}")
        cmd = [engine] + (["-n2"] if engine == "neato" else []) + [f"-T{fmt}", f"-Gdpi={dpi}" if fmt == "png" else "-Gdpi=72",
               str(out_base.with_suffix(".dot")), "-o", str(target)]
        subprocess.run(cmd, check=True, capture_output=True)
        written.append(target)
    return written


def reachability_heatmap(model, out_path: Path) -> Path:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from matplotlib.colors import ListedColormap
    from matplotlib.patches import Patch

    rows = [INTERNET] + sorted(model.hosts, key=node_sort_key)
    cols = sorted(model.hosts, key=node_sort_key) + [INTERNET]
    grid, text = [], []
    for s in rows:
        g_row, t_row = [], []
        for d in cols:
            if s == d:
                g_row.append(4)
                t_row.append("")
                continue
            ports = sorted(p for (a, b, p) in model.permissions if a == s and b == d)
            if not ports:
                g_row.append(0)
                t_row.append("")
                continue
            if d == INTERNET:
                g_row.append(1)
                t_row.append("out")
                continue
            exp = [p for p in ports if model.services_on_port(d, p)]
            weak = [p for p in exp if any(sv["cves"] or sv["misconfigurations"]
                                          for sv in model.services_on_port(d, p))]
            if weak:
                g_row.append(3)
            elif exp:
                g_row.append(2)
            else:
                g_row.append(1)
            t_row.append("/".join(map(str, exp)))
        grid.append(g_row)
        text.append(t_row)

    cmap = ListedColormap(["#ffffff", "#e7e7e7", "#84b9f3", "#dc3c3d", "#191919"])
    fig, ax = plt.subplots(figsize=(17, 15.5), dpi=150)
    ax.imshow(grid, cmap=cmap, vmin=0, vmax=4, aspect="equal", interpolation="nearest")
    for i, t_row in enumerate(text):
        for j, t in enumerate(t_row):
            if t:
                colour = "#ffffff" if grid[i][j] == 3 else INK
                ax.text(j, i, t, ha="center", va="center", fontsize=5.6 if len(t) > 4 else 6.5,
                        color=colour)
    ax.set_xticks(range(len(cols)))
    ax.set_yticks(range(len(rows)))
    ax.set_xticklabels([c if c == INTERNET else f"{c} {model.hosts[c]['name']}" for c in cols],
                       rotation=90, fontsize=7.5, color=INK)
    ax.set_yticklabels([r if r == INTERNET else f"{r} {model.hosts[r]['name']}" for r in rows],
                       fontsize=7.5, color=INK)
    ax.set_xticks([x - 0.5 for x in range(len(cols) + 1)], minor=True)
    ax.set_yticks([y - 0.5 for y in range(len(rows) + 1)], minor=True)
    ax.grid(which="minor", color="#e7e7e7", linewidth=0.5)
    ax.tick_params(which="both", length=0)
    for spine in ax.spines.values():
        spine.set_visible(False)

    def zone_bounds(seq):
        bounds, start = [], 0
        for k in range(1, len(seq) + 1):
            if k == len(seq) or model.zone_of(seq[k]) != model.zone_of(seq[start]):
                bounds.append((model.zone_of(seq[start]), start, k - 1))
                start = k
        return bounds

    for z, a, b in zone_bounds(cols):
        ax.axvline(b + 0.5, color=INK2, linewidth=1.2)
        ax.text((a + b) / 2, -1.2, z, ha="center", va="bottom", fontsize=8.5, color=INK, fontweight="bold")
    for z, a, b in zone_bounds(rows):
        ax.axhline(b + 0.5, color=INK2, linewidth=1.2)
        ax.text(len(cols) - 0.3, (a + b) / 2, z, ha="left", va="center", fontsize=8.5, color=INK,
                fontweight="bold")
    ax.set_xlabel("destination (one hop, connection initiated by the source)", fontsize=9, color=INK2)
    ax.set_ylabel("source", fontsize=9, color=INK2)
    ax.set_title(
        f"Reachability matrix - {model.model_version}; intra-zone {model.options['intra_zone']}\n"
        "cell text = ports where the destination declares a listening service",
        fontsize=11, color=INK, pad=46)
    legend = [Patch(facecolor="#ffffff", edgecolor="#c2c2c2", label="no permission (default deny)"),
              Patch(facecolor="#e7e7e7", label="permitted, but nothing listens (or egress 'out')"),
              Patch(facecolor="#84b9f3", label="exposed service, no CVE/MC declared"),
              Patch(facecolor="#dc3c3d", label="exposed service with CVE or misconfiguration"),
              Patch(facecolor="#191919", label="same host")]
    ax.legend(handles=legend, loc="upper center", bbox_to_anchor=(0.5, -0.12), ncol=3, fontsize=8.5,
              frameon=False)
    fig.tight_layout()
    fig.savefig(out_path, bbox_inches="tight", facecolor="#ffffff")
    plt.close(fig)
    return out_path


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="DFD: render DFD Level 1, rule graph and reachability matrix")
    LOADER.add_model_arguments(ap)
    ap.add_argument("--out", default=str(LOADER.DEFAULT_OUT))
    args = ap.parse_args(argv)
    try:
        model = LOADER.model_from_args(args)
    except LOADER.ValidationError as exc:
        print("DFD: input rejected", file=sys.stderr)
        for e in exc.errors:
            print(f"  - {e}", file=sys.stderr)
        return 2
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    written = []
    written += dfd_level1_figure(model, out / "dfd_level1")
    written += _render(connectivity_dot(model), out / "connectivity_graph", formats=("png",), engine="neato")
    written.append(reachability_heatmap(model, out / "reachability_matrix.png"))
    for p in written:
        print(f"  wrote {p}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
