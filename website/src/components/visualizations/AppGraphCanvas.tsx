import React, { useMemo } from 'react';
import type { AppGraphNodeItem } from '../../lib/types';

const KIND_LANES = [
  'IDENTITY_ROLE',
  'AUTH_SESSION',
  'PAGE',
  'API_ENDPOINT',
  'API_OPERATION_GROUP',
  'PARAMETER',
];

function visColor(vis: string): string {
  const v = vis.toUpperCase();
  if (v === 'ROLE_SPECIFIC') return '#f59e0b';
  if (v === 'AUTHENTICATED') return '#22d3ee';
  if (v === 'SESSION_SPECIFIC') return '#a78bfa';
  return '#10b981';
}

export function AppGraphCanvas({
  nodes,
  edges,
  onSelectNode,
}: {
  nodes: AppGraphNodeItem[];
  edges: Array<{ source_id: string; relation: string; target_id: string }>;
  onSelectNode: (node: AppGraphNodeItem) => void;
}) {
  const layout = useMemo(() => {
    const groups = new Map<string, AppGraphNodeItem[]>();
    for (const k of KIND_LANES) groups.set(k, []);
    for (const n of nodes) {
      const bucket = groups.has(n.kind) ? n.kind : 'PAGE';
      groups.get(bucket)!.push(n);
    }
    const activeLanes = Array.from(groups.entries()).filter(([, items]) => items.length > 0);
    const pos = new Map<string, { x: number; y: number }>();
    const laneW = 166;
    const nodeW = 148;
    const nodeH = 44;
    const rowGap = 14;
    let maxRows = 1;
    activeLanes.forEach(([, items], colIdx) => {
      maxRows = Math.max(maxRows, items.length);
      items.forEach((item, rowIdx) => {
        pos.set(item.node_id, {
          x: 16 + colIdx * laneW,
          y: 40 + rowIdx * (nodeH + rowGap),
        });
      });
    });
    const width = Math.max(640, 32 + activeLanes.length * laneW);
    const height = Math.max(220, 64 + maxRows * (nodeH + rowGap));
    return { pos, width, height, activeLanes, nodeW, nodeH, laneW };
  }, [nodes]);

  if (!nodes.length) {
    return (
      <div className="flex h-48 items-center justify-center rounded-xl border border-dashed border-[var(--border-strong)] text-xs text-[var(--text-muted)]">
        Ingest a HAR 1.2 archive to build an ApplicationStateGraph.
      </div>
    );
  }

  return (
    <div className="overflow-x-auto rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)]/80 p-1">
      <svg
        viewBox={`0 0 ${layout.width} ${layout.height}`}
        className="block h-auto w-full min-w-[600px]"
        role="img"
        aria-label="Passive application state graph"
      >
        {layout.activeLanes.map(([kind], idx) => (
          <text
            key={kind}
            x={16 + idx * layout.laneW + layout.nodeW / 2}
            y={22}
            textAnchor="middle"
            fill="var(--text-muted)"
            fontSize="8.5"
            fontFamily="JetBrains Mono, monospace"
          >
            {kind.replace(/_/g, ' ')}
          </text>
        ))}

        {edges.map((e, i) => {
          const src = layout.pos.get(e.source_id);
          const dst = layout.pos.get(e.target_id);
          if (!src || !dst) return null;
          const x1 = src.x + layout.nodeW / 2;
          const y1 = src.y + layout.nodeH / 2;
          const x2 = dst.x + layout.nodeW / 2;
          const y2 = dst.y + layout.nodeH / 2;
          return (
            <line
              key={`${e.source_id}-${e.relation}-${e.target_id}-${i}`}
              x1={x1}
              y1={y1}
              x2={x2}
              y2={y2}
              stroke="rgba(148,163,184,0.28)"
              strokeWidth={1.1}
            />
          );
        })}

        {nodes.map((node) => {
          const p = layout.pos.get(node.node_id);
          if (!p) return null;
          const stroke = visColor(node.visibility);
          return (
            <g
              key={node.node_id}
              transform={`translate(${p.x}, ${p.y})`}
              onClick={() => onSelectNode(node)}
              className="cursor-pointer"
            >
              <rect
                width={layout.nodeW}
                height={layout.nodeH}
                rx={8}
                fill="var(--bg-elevated)"
                stroke={stroke}
                strokeWidth={1.15}
              />
              <circle cx={10} cy={15} r={2.8} fill={stroke} />
              <text
                x={18}
                y={18}
                fill="var(--text-primary)"
                fontSize="9.4"
                fontWeight="500"
                fontFamily="JetBrains Mono, monospace"
              >
                {node.label.length > 18 ? `${node.label.slice(0, 17)}…` : node.label}
              </text>
              <text x={10} y={33} fill="var(--text-muted)" fontSize="8" fontFamily="Inter, sans-serif">
                {node.visibility.replace(/_/g, ' ')} · {node.scope_status}
              </text>
            </g>
          );
        })}
      </svg>
    </div>
  );
}
