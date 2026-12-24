// Serialize device-mutating runner requests so an install, helper probe, or
// tool run cannot stop/restart the emulator while another request is using it.
export function createOperationQueue() {
  let tail = Promise.resolve();
  return function enqueue(task) {
    const run = tail.then(() => task());
    tail = run.then(() => undefined, () => undefined);
    return run;
  };
}
