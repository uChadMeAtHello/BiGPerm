/* Read-only observer for local worker status; never starts or retries a source job. */
(() => {
  'use strict';
  const tray = document.getElementById('sourceActivity');
  if (!tray) return;
  const badge = document.getElementById('sourceActivityBadge');
  const problem = document.getElementById('sourceActivityConnection');
  const stateLabels = {idle:'Idle', running:'Running', complete:'Complete', cached:'Cached', partial:'Limited', failed:'Failed'};
  const rows = [...tray.querySelectorAll('[data-source-job]')].map(row => ({
    key:row.dataset.sourceJob, row, bar:row.querySelector('progress'),
    state:row.querySelector('[data-job-state]'), detail:row.querySelector('[data-job-detail]'),
    previous:'', lastChange:0,
  }));
  const number = new Intl.NumberFormat();
  const sizes = new Intl.NumberFormat(undefined,{maximumFractionDigits:1});
  const bytes = n => n >= 1048576 ? `${sizes.format(n / 1048576)} MiB` : `${sizes.format(n / 1024)} KiB`;
  let runningBefore = 0, timer, pending = false, failed = false, token;
  // Set only changed text, to avoid layout churn or announcing every status poll.
  const write = (node, value) => {if (node.textContent !== value) node.textContent = value;};
  function render(body) {
    const now = performance.now();
    let running = 0;
    for (const entry of rows) {
      const job = body[entry.key];
      if (!job || !Object.hasOwn(stateLabels, job.state)) throw new Error('Invalid activity data');
      const isRunning = job.state === 'running';
      if (isRunning) running += 1;
      const key = JSON.stringify(job);
      if (entry.previous !== key) {entry.previous = key; entry.lastChange = now;}
      entry.row.dataset.state = job.state;
      write(entry.state, stateLabels[job.state]);
      const counted = Number.isSafeInteger(job.completed) && job.completed >= 0;
      const known = counted && Number.isSafeInteger(job.total) && job.total > 0 && job.completed <= job.total;
      // Only the current phase fills. Indeterminate runs use the native animation.
      entry.bar.hidden = !(isRunning || job.state === 'complete' || job.state === 'cached');
      entry.bar.dataset.measured = String(known || !isRunning);
      if (isRunning && known) {entry.bar.max = job.total; entry.bar.value = job.completed;}
      else if (!isRunning) {entry.bar.max = 1; entry.bar.value = 1;}
      else entry.bar.removeAttribute('value');
      const format = job.unit === 'bytes' ? bytes : n => number.format(n);
      let status = job.label;
      if (isRunning && counted) status += ` · ${format(job.completed)}${known ? ' / '+format(job.total) : ''}${job.unit === 'bytes' ? '' : ' '+job.unit}`;
      const age = Math.floor((now-entry.lastChange)/1000);
      if (isRunning && age >= 15) status += ` · No progress update for ${age}s`;
      write(entry.detail, status);
    }
    if (running && !runningBefore) tray.open = true;
    runningBefore = running;
    const attention = rows.some(({row}) => ['failed','partial'].includes(row.dataset.state));
    const finished = rows.some(({row}) => ['complete','cached'].includes(row.dataset.state));
    write(badge, running ? `${running} running` : attention ? 'Review results' : finished ? 'See results' : 'Idle');
    return running;
  }
  function schedule(delay) {clearTimeout(timer); if (!document.hidden) timer = setTimeout(poll, delay);}
  async function poll() {
    if (pending || document.hidden) return;
    pending = true;
    const abort = new AbortController();
    const timeout = setTimeout(() => abort.abort(), 5000);
    let running = 0;
    try {
      const options = {cache:'no-store',signal:abort.signal,credentials:'same-origin'};
      if (!token) {
        const session = await fetch('/api/session', options);
        if (!session.ok) throw new Error('Session unavailable');
        token = (await session.json()).local_request_token;
        if (typeof token !== 'string' || !token) {token = undefined; throw new Error('Session unavailable');}
      }
      const reply = await fetch('/api/activity/status', {...options,headers:{'X-BiGPerm-Local-Token':token}});
      if (reply.status === 403) token = undefined;
      if (!reply.ok) throw new Error('Status unavailable');
      running = render(await reply.json());
      problem.hidden = true;
      failed = false;
    } catch (_) {
      write(badge, 'Status unavailable');
      write(problem, 'Could not reach the local status service. Shown results may be stale; this does not mean the pull failed.');
      problem.hidden = false;
      if (!failed) tray.open = true;
      failed = true;
    } finally {
      clearTimeout(timeout);
      pending = false;
      schedule(running || tray.open ? 1500 : 3500);
    }
  }
  tray.addEventListener('toggle', () => {if (tray.open) void poll();});
  document.addEventListener('visibilitychange', () => {if (document.hidden) clearTimeout(timer); else void poll();});
  void poll();
})();
