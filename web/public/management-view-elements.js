'use strict';

// The elements of one view of saved connections, by name. The names are the ids of index.html. The
// view of the page itself has no prefix: its names are its ids. A view with a prefix gets copies of
// those elements, so it is made before anything is filled in: the list and what is said about it go
// into place, the notice about a moved connection and the two dialogs beside the page's own. Every id
// in a copy, and every label or description that names one, has the prefix, so that no id is in the
// page twice. management-connection-view.js takes the answer as elements. No browser global but
// window is defined here (see eslint.config.cjs).
(window.ThreatlintManagement ||= {}).createViewElements = function createViewElements({
  document,
  prefix = '',
  place,
}) {
  // Each of these holds the id of an element, or several with spaces between them.
  const NAMING = ['id', 'for', 'aria-labelledby', 'aria-describedby', 'aria-controls'];
  const elementWith = id => document.getElementById(id);
  /** The id that the element with this name has in the page. */
  const idOf = name => `${prefix}${name}`;
  /** The name of an element of this view. */
  const nameOf = element => element.id.slice(prefix.length);

  /** Makes a copy of a part of the page one of this view. */
  function own(copy) {
    for (const element of [copy, ...copy.querySelectorAll('*')])
      for (const attribute of NAMING) {
        const names = element.getAttribute(attribute);
        if (names) element.setAttribute(attribute, names.split(' ').map(idOf).join(' '));
      }
    // The shell wires only the close buttons that index.html has.
    for (const control of copy.querySelectorAll('.close-dialog'))
      control.addEventListener('click', () => copy.close());
    return copy;
  }
  if (prefix) {
    for (const name of [
      'organization-note',
      'organization-received',
      'management-connections',
      'organization-removed',
      'management-connections-error',
    ])
      place.append(own(document.getElementById(name).cloneNode(true)));
    for (const name of [
      'organization-moved',
      'management-connection-dialog',
      'management-history-dialog',
    ])
      document.getElementById(name).after(own(document.getElementById(name).cloneNode(true)));
  }
  return { $: name => elementWith(idOf(name)), idOf, nameOf };
};
