'use strict';

// The question of a change that needs a newer sign-in. The server makes some changes of an organization
// only for somebody who signed in with GitHub not too long ago, and answers 403 sign_in_again to the
// others, before it changed anything. This part then asks for that sign-in, once for the whole page and in
// the same words for every change, and sends the same request once more with its token. The profile's
// transport calls through() for each request about an organization (web-profile.js), so no page or dialog
// knows of it; an app whose server never gives that answer never shows it.
// The token goes only into that one request: it is kept nowhere here. When the person closes the question,
// the caller gets the first answer, whose text says that nothing was changed.
(() => {
  const $ = id => document.getElementById(id);
  // The question that is open: every request that was refused meanwhile waits for the same answer.
  let asking = null;
  // Whether the server refused the last new sign-in too: it may have been of another account, so GitHub is
  // asked in any case the next time.
  let isRefused = false;

  /** Asks for the sign-in. Answers its token, or null when the person closes the question. */
  function ask() {
    const dialog = $('sign-in-again-dialog');
    const button = $('sign-in-again-button');
    const reason = $('sign-in-again-error');
    return new Promise(resolve => {
      const listening = new AbortController();
      const { signal } = listening;
      let token = null;
      const signIn = async () => {
        button.disabled = true;
        reason.textContent = '';
        try {
          // Within the click and before any await: a browser blocks the window otherwise.
          const answered = await window.ThreatlintAuth.signInAgain({ askGitHub: isRefused });
          // A sign-in that ends after the question was closed makes no change any more.
          if (signal.aborted) return;
          token = answered;
          dialog.close();
        } catch (error) {
          if (!signal.aborted) reason.textContent = error.message;
        } finally {
          if (!signal.aborted) button.disabled = false;
        }
      };
      const closed = () => {
        listening.abort();
        resolve(token);
      };
      button.addEventListener('click', signIn, { signal });
      dialog.addEventListener('close', closed, { signal });
      button.disabled = false;
      reason.textContent = '';
      dialog.showModal();
    });
  }

  async function needsSignIn(response) {
    if (response.status !== 403) return false;
    const answer = await response
      .clone()
      .json()
      .catch(() => null);
    return answer?.code === 'sign_in_again';
  }

  /**
   * Sends a request with send(headers), and once more after a new sign-in when the server asks for one.
   * A request that brings its own proof is sent as it is: its page asked for that already.
   */
  async function through(headers, send) {
    const response = await send(headers);
    if (headers.has('Authorization') || !(await needsSignIn(response))) return response;
    asking ||= ask().finally(() => {
      asking = null;
    });
    const token = await asking;
    if (!token) return response;
    const proven = new Headers(headers);
    proven.set('Authorization', `Bearer ${token}`);
    const repeated = await send(proven);
    isRefused = await needsSignIn(repeated);
    return repeated;
  }

  window.ThreatlintSignInAgain = Object.freeze({ through });
})();
