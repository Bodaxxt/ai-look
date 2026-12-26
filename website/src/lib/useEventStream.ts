import { useEffect, useState } from 'react';
import type { ConnectionState } from './types';

export interface LiveEvent {
  type: string;
  timestamp: string;
  payload?: Record<string, unknown>;
}

export function useEventStream(onEvent?: (evt: LiveEvent) => void): {
  connectionState: ConnectionState;
  lastEvent: LiveEvent | null;
} {
  const [connectionState, setConnectionState] = useState<ConnectionState>('reconnecting');
  const [lastEvent, setLastEvent] = useState<LiveEvent | null>(null);

  useEffect(() => {
    if (typeof EventSource === 'undefined') {
      setConnectionState('unavailable');
      return;
    }

    let closed = false;
    let source: EventSource | null = null;
    let retryTimer: ReturnType<typeof setTimeout> | null = null;

    const connect = () => {
      if (closed) return;
      try {
        source = new EventSource('/api/v1/events/stream');
        source.onopen = () => {
          if (!closed) setConnectionState('connected');
        };
        source.onmessage = (msg) => {
          if (closed) return;
          try {
            const parsed = JSON.parse(msg.data) as LiveEvent;
            setLastEvent(parsed);
            onEvent?.(parsed);
          } catch {
            // Ignore malformed heartbeat/comment lines.
          }
        };
        source.onerror = () => {
          if (closed) return;
          setConnectionState('reconnecting');
          source?.close();
          source = null;
          retryTimer = setTimeout(connect, 3000);
        };
      } catch {
        setConnectionState('unavailable');
      }
    };

    connect();
    return () => {
      closed = true;
      if (retryTimer) clearTimeout(retryTimer);
      source?.close();
    };
  }, [onEvent]);

  return { connectionState, lastEvent };
}
