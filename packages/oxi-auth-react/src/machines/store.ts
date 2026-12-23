export type StateListener = () => void;

/**
 * Minimal external store compatible with React `useSyncExternalStore`.
 */
export class StateStore<S, A> {
  private state: S;
  private readonly reducer: (state: S, action: A) => S;
  private readonly listeners = new Set<StateListener>();

  constructor(initial: S, reducer: (state: S, action: A) => S) {
    this.state = initial;
    this.reducer = reducer;
  }

  readonly getSnapshot = (): S => this.state;

  readonly subscribe = (listener: StateListener): (() => void) => {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  };

  dispatch(action: A): S {
    const next = this.reducer(this.state, action);
    if (!Object.is(next, this.state)) {
      this.state = next;
      for (const listener of this.listeners) {
        listener();
      }
    }
    return this.state;
  }
}
