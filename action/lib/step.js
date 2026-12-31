'use strict';

// Each of the action's three steps, run so that an error nobody foresaw is
// told as Guard's own, never passed over: it is Guard not running, so it
// fails the job in enforce mode, and what the step had started is undone.

const { teller } = require('./commands');
const { readInputs } = require('./inputs');

function step(name, body, undo = () => []) {
  return (sys) => {
    try {
      return body(sys);
    } catch (e) {
      const t = teller(sys.out);
      const enforce = readInputs(sys.env).inputs.mode === 'enforce';
      const tell = enforce ? t.error : t.warning;
      tell(`Guard met an error of its own in the ${name}: ${e && e.message}`, 'Guard: an error of its own');
      try {
        for (const p of undo(sys)) tell(p, 'Guard: guardd-linux was not stopped');
      } catch (again) {
        tell(`guardd-linux may still be running: ${again && again.message}`, 'Guard: guardd-linux was not stopped');
      }
      return enforce ? 1 : 0;
    }
  };
}

module.exports = { step };
