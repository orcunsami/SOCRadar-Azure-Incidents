const fs = require('node:fs');
const path = require('node:path');

const [, , executable, collection, environment, report] = process.argv;
const newman = require(path.resolve(path.dirname(fs.realpathSync(executable)), '..'));

// Keep the request bodies and credentials out of the exported report.
// Newman's full JSON reporter can exceed the V8 string-size limit on large pages.
newman.run({
  collection: JSON.parse(fs.readFileSync(collection, 'utf8')),
  environment: JSON.parse(fs.readFileSync(environment, 'utf8')),
  delayRequest: 1100,
  timeoutRequest: 90000,
  timeout: 600000,
  reporters: [],
}, (error, summary) => {
  if (error || !summary?.run || summary.run.error) {
    console.error('Newman could not finish the run');
    process.exitCode = 3;
    return;
  }
  const run = summary.run;
  const executions = run.executions.map(execution => ({
    item: { name: execution.item?.name || 'Unknown request' },
    response: Boolean(execution.response),
    statusCode: execution.response?.code,
    assertions: (execution.assertions || []).map(assertion => ({
      assertion: assertion.assertion,
      skipped: Boolean(assertion.skipped),
      error: Boolean(assertion.error),
    })),
  }));
  const runtimeFailures = run.failures.filter(failure => !failure.at.startsWith('assertion')).map(failure => ({
    at: failure.at,
    item: failure.source?.name || 'Unknown request',
  }));
  fs.writeFileSync(report, JSON.stringify({ run: { stats: run.stats, executions, runtimeFailures } }), { mode: 0o600 });
});
