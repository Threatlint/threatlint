'use strict';

// A change that the person confirms on the confirmation page (web/confirm/), which has a host of its
// own: the same in both apps, for whoever asks for one. The server answers such a request with
// { confirmation: { id, kind, state, until, link } } in place of its result
// (web/lib/routes/shared-confirmations.cjs). This opens the link and waits, with one small dialog, until
// the person has answered there. No message passes between the two pages: only the server is asked.
//
//   createConfirmation(env, { api, organization }) -> { host(), follow(answer) }
//     env              the page: { document, window, setTimeout, clearTimeout }
//     api(path, { method, body })   asks the server; its errors have the status
//     organization()   the open organization as the server answered it last: { id, confirmsOnPage,
//                      confirmationPage }, or null
//   host()           where its changes are confirmed, or '' when this app makes them itself
//   follow(answer)   answer is the request that was just sent, as a promise. Resolves to what the server
//                    answered, or to null once the person has confirmed: then read again what changed.
//                    A request that was cancelled or got too old is an error that says so
//
// Call follow() in the click itself: only then may a page open a tab. The desktop app opens none, and
// gives the link to the browser once it is known (desktop/main.cjs).
(createConfirmation => {
  window.ThreatlintConfirmation = Object.freeze({ createConfirmation });
})(function createConfirmation(env, { api, organization }) {
  const { checkedHttpsUrl } = env.window.ThreatlintKernel;
  const { titleOf } = env.window.ThreatlintConfirmationWords;
  const { document, window, setTimeout, clearTimeout } = env;
  const ASK_AGAIN_MS = 2000;
  const ENDS = Object.freeze({
    declined: 'This was cancelled. Nothing was changed.',
    expired: 'This was not confirmed within 15 minutes. Nothing was changed. Try again.',
  });
  const $ = id => document.getElementById(id);

  function host() {
    const { confirmsOnPage, confirmationPage } = organization() ?? {};
    return confirmsOnPage ? new URL(confirmationPage).host : '';
  }
  /** An empty tab for the link that comes, or null where there is no page or no tab may open. */
  function openTab() {
    const tab = host() ? window.open('', '_blank') : null;
    // What opens there later has no way back to this page.
    if (tab) tab.opener = null;
    return tab;
  }

  /** Shows the dialog until the request was answered: resolves when it was confirmed. */
  function answered({ id, kind }, link, tab) {
    const place = `/api/shared-library/confirmations/${encodeURIComponent(id)}`;
    const query = `?organization=${encodeURIComponent(organization().id)}`;
    const showPage = () => window.open(link, '_blank', 'noopener');
    if (tab) tab.location.replace(link);
    else showPage();
    const dialog = $('confirmation-dialog');
    const cancel = $('confirmation-cancel');
    $('confirmation-title').textContent = titleOf(kind);
    $('confirmation-host').textContent = new URL(link).host;
    cancel.disabled = false;
    dialog.showModal();
    return new Promise((resolve, reject) => {
      const waiting = new AbortController();
      const isOver = () => waiting.signal.aborted;
      const listen = (target, name, run) =>
        target.addEventListener(name, run, { signal: waiting.signal });
      let timer;
      let isAsking = false;
      function end(state, problem = ENDS[state]) {
        if (isOver()) return;
        waiting.abort();
        clearTimeout(timer);
        dialog.close();
        if (state === 'confirmed') resolve();
        else reject(new Error(problem));
      }
      async function ask() {
        if (isAsking || isOver()) return;
        isAsking = true;
        clearTimeout(timer);
        try {
          const { state } = await api(`${place}${query}`);
          if (state !== 'waiting') end(state);
        } catch (error) {
          // Without an answer it is asked again. A refusal stays one.
          if (error.status >= 400 && error.status < 500 && error.status !== 429)
            end('', error.message);
        }
        isAsking = false;
        if (!isOver() && document.visibilityState !== 'hidden')
          timer = setTimeout(ask, ASK_AGAIN_MS);
      }
      async function takeBack() {
        if (cancel.disabled) return;
        cancel.disabled = true;
        try {
          const { state } = await api(`${place}/decline${query}`, { method: 'POST', body: {} });
          end(state);
        } catch {
          end(
            '',
            'The request could not be cancelled. It ends by itself after 15 minutes, and nothing changes before you confirm it on the page.',
          );
        }
      }
      listen($('confirmation-again'), 'click', showPage);
      listen(cancel, 'click', takeBack);
      // Escape, or a click beside the dialog.
      listen(dialog, 'close', takeBack);
      // Back from the page: what was done there shows at once.
      listen(window, 'focus', ask);
      listen(document, 'visibilitychange', () => {
        if (document.visibilityState !== 'hidden') void ask();
      });
      timer = setTimeout(ask, ASK_AGAIN_MS);
    });
  }

  async function follow(answer) {
    const tab = openTab();
    let isLeaving = false;
    try {
      const result = await answer;
      if (!result?.confirmation) return result;
      const link = checkedHttpsUrl(result.confirmation.link);
      if (!link) throw new Error('The address of the confirmation page cannot be used.');
      isLeaving = true;
      await answered(result.confirmation, link, tab);
      return null;
    } finally {
      if (!isLeaving) tab?.close();
    }
  }
  return { host, follow };
});
