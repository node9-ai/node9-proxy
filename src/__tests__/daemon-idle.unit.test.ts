// fw#572: a dashboard machine's daemon no longer exits after 12 idle hours.
import { describe, it, expect, vi } from 'vitest';
import { onIdleTimeout } from '../daemon/idle';

const deps = (dashboard: () => boolean) => ({
  dashboard,
  refresh: vi.fn(),
  keepRunning: vi.fn(),
  exit: vi.fn(),
});

describe('onIdleTimeout', () => {
  it('a dashboard machine keeps running and asks for a refresh', () => {
    const d = deps(() => true);
    onIdleTimeout(d);
    expect(d.exit).not.toHaveBeenCalled();
    expect(d.refresh).toHaveBeenCalledOnce();
    expect(d.keepRunning).toHaveBeenCalledOnce();
  });

  it('any other machine keeps the old idle exit', () => {
    const d = deps(() => false);
    onIdleTimeout(d);
    expect(d.exit).toHaveBeenCalledOnce();
    expect(d.keepRunning).not.toHaveBeenCalled();
    expect(d.refresh).not.toHaveBeenCalled();
  });

  it('unreadable credentials fall back to the exit', () => {
    const d = deps(() => {
      throw new Error('bad credentials.json');
    });
    onIdleTimeout(d);
    expect(d.exit).toHaveBeenCalledOnce();
  });

  it('a refresh that throws still keeps the daemon running', () => {
    const d = deps(() => true);
    d.refresh.mockImplementation(() => {
      throw new Error('spawn failed');
    });
    onIdleTimeout(d);
    expect(d.keepRunning).toHaveBeenCalledOnce();
    expect(d.exit).not.toHaveBeenCalled();
  });
});
