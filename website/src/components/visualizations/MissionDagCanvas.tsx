import React, { useMemo } from 'react';
import type { MissionTaskNode } from '../../lib/types';

const NODE_W = 216;
const NODE_H = 74;
const GAP_X = 64;
const GAP_Y = 24;
const PAD_X = 28;
const PAD_Y = 28;

function colorForState(state: string): { stroke: string; fill: string; dot: string } {
  const s = state.toUpperCase();
  if (s === 'COMPLETED') return { stroke: '#10b981', fill: 'rgba(16,185,129,0.10)', dot: '#10b981' };
  if (s === 'RUNNING' || s === 'LEASED') return { stroke: '#22d3ee', fill: 'rgba(34,211,238,0.14)', dot: '#22d3ee' };
  if (s === 'WAITING_APPROVAL') return { stroke: '#f59e0b', fill: 'rgba(245,158,11,0.12)', dot: '#f59e0b' };
  if (s === 'FAILED' || s === 'BLOCKED' || s === 'CANCELLED') return { stroke: '#f43f5e', fill: 'rgba(244,63,94,0.11)', dot: '#f43f5e' };
  if (s === 'READY') return { stroke: '#38bdf8', fill: 'rgba(56,189,248,0.10)', dot: '#38bdf8' };
  return { stroke: 'rgba(148,163,184,0.35)', fill: 'rgba(17,24,36,0.9)', dot: '#64748b' };
}

export function MissionDagCanvas({
  tasks,
  selectedTaskId,
  onSelectTask,
}: {
  tasks: MissionTaskNode[];
  selectedTaskId?: string | null;
  onSelectTask: (task: MissionTaskNode) => void;
}) {
  const layout = useMemo(() => {
    const byId = new Map(tasks.map((t) => [t.task_id, t]));
    const depthCache = new Map<string, number>();

    const getDepth = (id: string, seen = new Set<string>()): number => {
      if (depthCache.has(id)) return depthCache.get(id)!;
      if (seen.has(id)) return 0;
      seen.add(id);
      const t = byId.get(id);
      if (!t || !t.depends_on.length) {
        depthCache.set(id, 0);
        return 0;
      }
      const d = 1 + Math.max(...t.depends_on.map((dep) => getDepth(dep, new Set(seen))));
      depthCache.set(id, d);
      return d;
    };

    const columns = new Map<number, MissionTaskNode[]>();
    for (const t of tasks) {
      const d = getDepth(t.task_id);
      if (!columns.has(d)) columns.set(d, []);
      columns.get(d)!.push(t);
    }

    const pos = new Map<string, { x: number; y: number }>();
    let maxCol = 0;
    let maxRows = 1;
    for (const [col, items] of Array.from(columns.entries()).sort((a, b) => a[0] - b[0])) {
      maxCol = Math.max(maxCol, col);
      maxRows = Math.max(maxRows, items.length);
      items.sort((a, b) => b.priority - a.priority || a.task_id.localeCompare(b.task_id));
      items.forEach((item, row) => {
        pos.set(item.task_id, {
          x: PAD_X + col * (NODE_W + GAP_X),
          y: PAD_Y + row * (NODE_H + GAP_Y),
        });
      });
    }

    const width = Math.max(640, PAD_X * 2 + (maxCol + 1) * NODE_W + maxCol * GAP_X);
    const height = Math.max(220, PAD_Y * 2 + maxRows * NODE_H + (maxRows - 1) * GAP_Y);
    return { pos, width, height, byId };
  }, [tasks]);

  if (!tasks.length) {
    return (
      <div className="flex h-48 items-center justify-center rounded-xl border border-dashed border-[var(--border-strong)] text-xs text-[var(--text-muted)]">
        No DAG tasks registered for this mission.
      </div>
    );
  }

  return (
    <div className="overflow-x-auto rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)]/80">
      <svg
        width={layout.width}
        height={layout.height}
        viewBox={`0 0 ${layout.width} ${layout.height}`}
        className="block min-w-full"
        role="img"
        aria-label="Autonomous mission task dependency graph"
      >
        <defs>
          <marker id="dag-arrow" markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto">
            <path d="M0,1 L7,4 L0,7 Z" fill="rgba(148,163,184,0.55)" />
          </marker>
          <marker id="dag-arrow-active" markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto">
            <path d="M0,1 L7,4 L0,7 Z" fill="#22d3ee" />
          </marker>
        </defs>

        {/* Edges */}
        {tasks.map((task) => {
          const dst = layout.pos.get(task.task_id);
          if (!dst) return null;
          return task.depends_on.map((depId) => {
            const src = layout.pos.get(depId);
            if (!src) return null;
            const x1 = src.x + NODE_W;
            const y1 = src.y + NODE_H / 2;
            const x2 = dst.x;
            const y2 = dst.y + NODE_H / 2;
            const mx = (x1 + x2) / 2;
            const active = task.state === 'RUNNING' || task.state === 'LEASED';
            return (
              <g key={`${depId}->${task.task_id}`}>
                <path
                  d={`M ${x1} ${y1} C ${mx} ${y1}, ${mx} ${y2}, ${x2} ${y2}`}
                  fill="none"
                  stroke={active ? '#22d3ee' : 'rgba(148,163,184,0.34)'}
                  strokeWidth={active ? 2 : 1.4}
                  className={active ? 'animate-signal-flow' : ''}
                  markerEnd={active ? 'url(#dag-arrow-active)' : 'url(#dag-arrow)'}
                />
              </g>
            );
          });
        })}

        {/* Nodes */}
        {tasks.map((task) => {
          const p = layout.pos.get(task.task_id);
          if (!p) return null;
          const colors = colorForState(task.state);
          const selected = selectedTaskId === task.task_id;
          return (
            <g
              key={task.task_id}
              transform={`translate(${p.x}, ${p.y})`}
              onClick={() => onSelectTask(task)}
              className="cursor-pointer"
            >
              <rect
                width={NODE_W}
                height={NODE_H}
                rx={10}
                fill={colors.fill}
                stroke={selected ? '#e8eef6' : colors.stroke}
                strokeWidth={selected ? 2 : 1.2}
              />
              <circle cx={14} cy={18} r={3.5} fill={colors.dot} />
              <text
                x={24}
                y={21}
                fill="var(--accent-cyan)"
                fontSize="9.5"
                fontFamily="JetBrains Mono, monospace"
              >
                {task.capability.slice(0, 22)}
              </text>
              <text
                x={NODE_W - 10}
                y={21}
                textAnchor="end"
                fill="var(--text-muted)"
                fontSize="9"
                fontFamily="JetBrains Mono, monospace"
              >
                P{task.priority}
              </text>
              <text
                x={12}
                y={41}
                fill="var(--text-primary)"
                fontSize="11.5"
                fontWeight="600"
                fontFamily="Inter, sans-serif"
              >
                {task.title.length > 26 ? `${task.title.slice(0, 25)}…` : task.title}
              </text>
              <text
                x={12}
                y={60}
                fill="var(--text-secondary)"
                fontSize="9.5"
                fontFamily="JetBrains Mono, monospace"
              >
                {task.state} · {task.requests_spent} req
              </text>
            </g>
          );
        })}
      </svg>
    </div>
  );
}
