'use strict';

/**
 * What confirmation.js uses of a page's window, for the suites whose page asks for a confirmation: the
 * tabs that it opens and the person coming back to it. blocked is a browser that opens no tab, or the
 * desktop app, which gives an address to the browser instead.
 *
 *   opened     each window.open: { url, features, opener, closed }. url follows where the tab is sent
 *   globals    what the page's window needs: { open, addEventListener }
 *   comeBack   the person returns to the page, which then asks at once what became of the request
 */
function confirmationTabs({ blocked = false } = {}) {
  const opened = [];
  const target = new EventTarget();
  const open = (url, name, features = '') => {
    const tab = { url, features, opener: 'the page', closed: false };
    opened.push(tab);
    if (blocked || features.includes('noopener')) return null;
    tab.location = { replace: to => (tab.url = to) };
    tab.close = () => (tab.closed = true);
    return tab;
  };
  return {
    opened,
    globals: { open, addEventListener: target.addEventListener.bind(target) },
    comeBack: () => target.dispatchEvent(new Event('focus')),
  };
}

module.exports = { confirmationTabs };
