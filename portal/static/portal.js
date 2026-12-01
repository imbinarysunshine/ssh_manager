const proposal = document.querySelector('#proposal');

const warning = document.getElementById('portal-warning');
if (warning) {
  const message = warning.querySelector('#warning-message');
  const signIn = warning.querySelector('#warning-sign-in');
  const inFlight = new WeakSet();

  function showWarning(text, sessionEnded = false) {
    message.textContent = text;
    signIn.hidden = !sessionEnded;
    if (!warning.open) warning.showModal();
  }

  document.addEventListener('submit', async (event) => {
    const form = event.target;
    const submitter = event.submitter;
    const method = submitter?.hasAttribute('formmethod') ? submitter.formMethod : form.method;
    if (method !== 'post' && method !== 'get') return;
    const url = new URL(submitter?.hasAttribute('formaction') ? submitter.formAction : form.action);
    if (url.origin !== location.origin) return;
    event.preventDefault();
    if (inFlight.has(form)) return;
    inFlight.add(form);
    const fields = new URLSearchParams(new FormData(form, submitter));
    const options = { method, headers: { Accept: 'application/json' }, redirect: 'error' };
    if (method === 'get') url.search = fields;
    else options.body = fields;

    try {
      const response = await fetch(url, options);
      const result = await response.json();
      if (!response.ok) {
        showWarning(result.error || 'The portal could not complete this action.', response.status === 401);
        return;
      }
      const destination = new URL(result.location, location.origin);
      if (!result.location || destination.origin !== location.origin) throw new Error('Invalid destination');
      location.assign(destination);
    } catch {
      showWarning(method === 'post'
        ? 'The portal did not confirm the result. Check the current status before submitting again.'
        : 'Could not load the results. Try again in a moment.');
    } finally {
      inFlight.delete(form);
    }
  });
}

const jiraStatus = document.querySelector('[data-jira-status]');
if (jiraStatus) {
  const deadline = Date.now() + 60_000;
  const refresh = document.createElement('a');
  refresh.href = location.pathname;
  refresh.textContent = 'Refresh ticket status';

  async function checkJiraTicket() {
    try {
      const response = await fetch(jiraStatus.dataset.jiraStatus, { signal: AbortSignal.timeout(5000) });
      if (response.status === 401 || response.status === 404) {
        jiraStatus.replaceChildren(refresh);
        return;
      }
      if (response.ok) {
        const ticket = await response.json();
        if (ticket.url) {
          const link = document.createElement('a');
          link.href = ticket.url;
          link.textContent = `View Jira ticket ${ticket.key}`;
          jiraStatus.replaceChildren(link);
          return;
        }
        if (ticket.state !== 'pending') {
          jiraStatus.textContent = ticket.key || 'Jira delivery needs review. Your access request was saved.';
          return;
        }
      }
    } catch {
      // Retry transient connection failures within the same polling window.
    }
    if (Date.now() < deadline) {
      setTimeout(checkJiraTicket, 2000);
    } else {
      jiraStatus.replaceChildren('Jira delivery is taking longer than expected. ', refresh);
    }
  }

  setTimeout(checkJiraTicket, 1000);
}

for (const picker of document.querySelectorAll('[data-person-picker]')) {
  const input = picker.querySelector('input[type="search"]');
  const menu = picker.querySelector('[data-person-menu]');
  const list = picker.querySelector('[data-person-options]');
  const status = picker.querySelector('[role="status"]');
  const selections = picker.querySelector('[data-person-selections]');
  const multiple = picker.dataset.multiple === 'true';
  const selected = new Map();
  let matches = [];
  let active = -1;
  let timer;
  let request;

  function closeMenu() {
    menu.hidden = true;
    input.setAttribute('aria-expanded', 'false');
    input.removeAttribute('aria-activedescendant');
  }

  function cancelSearch() {
    clearTimeout(timer);
    request?.abort();
    request = undefined;
    matches = [];
    active = -1;
    closeMenu();
  }

  function updateSelection() {
    selections.replaceChildren();
    for (const person of selected.values()) {
      const field = document.createElement('input');
      field.type = 'hidden';
      field.name = picker.dataset.field;
      field.value = person.id;
      const chip = document.createElement('span');
      chip.className = 'person-chip';
      chip.title = person.email;
      const remove = document.createElement('button');
      remove.type = 'button';
      remove.textContent = '×';
      remove.setAttribute('aria-label', `Remove ${person.name} from selection`);
      remove.addEventListener('click', () => {
        selected.delete(person.id);
        updateSelection();
        input.focus();
      });
      chip.append(person.name, remove);
      selections.append(field, chip);
    }
    input.setCustomValidity(selected.size ? '' : 'Select a person from the search results.');
    status.textContent = selected.size ? `${selected.size} selected` : 'Enter at least 2 characters.';
    picker.dispatchEvent(new Event('change', { bubbles: true }));
  }

  function select(person) {
    if (multiple && selected.size >= 100) {
      status.textContent = 'Select up to 100 people per request.';
      return;
    }
    if (!multiple) selected.clear();
    selected.set(person.id, person);
    input.value = '';
    cancelSearch();
    updateSelection();
    input.focus();
  }

  function showResults(people, more) {
    matches = people.filter(person => !selected.has(person.id));
    list.replaceChildren();
    for (const person of matches) {
      const option = document.createElement('li');
      option.id = `${list.id}-${person.id}`;
      option.setAttribute('role', 'option');
      option.setAttribute('aria-selected', 'false');
      const name = document.createElement('strong');
      name.textContent = person.name;
      const email = document.createElement('small');
      email.textContent = person.email;
      option.append(name, email);
      if (person.access) {
        const access = document.createElement('small');
        access.textContent = `Approved access · ${person.access}`;
        option.append(access);
      }
      option.addEventListener('pointerdown', event => event.preventDefault());
      option.addEventListener('click', () => select(person));
      list.append(option);
    }
    menu.hidden = !matches.length;
    input.setAttribute('aria-expanded', String(!menu.hidden));
    status.textContent = more ? 'Showing up to 20 matches. Keep typing to narrow your search.'
      : matches.length ? `${matches.length} ${matches.length === 1 ? 'match' : 'matches'}`
      : people.length ? 'Matching people are already selected.' : 'No matching people.';
  }

  function scheduleSearch() {
    cancelSearch();
    const term = input.value.trim();
    if ([...term].length < 2) {
      status.textContent = 'Enter at least 2 characters.';
      return;
    }
    status.textContent = 'Searching…';
    timer = setTimeout(async () => {
      const current = new AbortController();
      request = current;
      const query = new URLSearchParams({ q: term, mode: picker.dataset.mode });
      try {
        const response = await fetch(`/people/search?${query}`, { signal: current.signal });
        if (!response.ok) throw new Error('Directory search failed');
        const { people, more } = await response.json();
        if (request === current) showResults(people, more);
      } catch {
        if (request === current) status.textContent = 'People search is unavailable. Try again.';
      }
    }, 200);
  }

  input.addEventListener('input', scheduleSearch);
  input.addEventListener('focus', () => { if (input.value.trim()) scheduleSearch(); });
  input.addEventListener('blur', () => {
    cancelSearch();
    status.textContent = selected.size ? `${selected.size} selected` : 'Enter at least 2 characters.';
  });
  input.addEventListener('keydown', event => {
    if (event.key === 'Escape') cancelSearch();
    if (event.key === 'Enter') {
      event.preventDefault();
      if (active >= 0) select(matches[active]);
      else if (matches.length === 1) select(matches[0]);
    }
    if (matches.length && ['ArrowDown', 'ArrowUp'].includes(event.key)) {
      event.preventDefault();
      const previous = list.children[active];
      previous?.setAttribute('aria-selected', 'false');
      active = event.key === 'ArrowDown' ? (active + 1) % matches.length
        : (active <= 0 ? matches.length - 1 : active - 1);
      const option = list.children[active];
      option.setAttribute('aria-selected', 'true');
      input.setAttribute('aria-activedescendant', option.id);
      option.scrollIntoView({ block: 'nearest' });
    }
  });
  updateSelection();
}

if (proposal) {
  const clientSearch = document.querySelector('#client-search');
  const picker = document.querySelector('#client-picker');
  const trigger = document.querySelector('#client-trigger');
  const clientInput = proposal.elements.client;
  const clientRows = [...document.querySelectorAll('.client-row')];
  const serverSection = document.querySelector('#servers');
  const serverHeading = document.querySelector('#server-heading');
  const serverOptions = document.querySelector('#server-options');
  const selection = document.querySelector('#selection');
  const submit = proposal.querySelector('button[type="submit"]');

  function filterClients() {
    const term = clientSearch.value.trim().toLowerCase();
    clientRows.forEach(row => {
      row.hidden = !row.dataset.client.toLowerCase().includes(term);
    });
    document.querySelector('#no-clients').hidden = clientRows.some(row => !row.hidden);
  }

  clientSearch.addEventListener('input', filterClients);
  picker.addEventListener('toggle', () => {
    if (picker.open) {
      clientSearch.value = '';
      filterClients();
      clientSearch.focus();
    }
  });
  document.addEventListener('click', event => {
    if (!picker.contains(event.target)) picker.open = false;
  });
  picker.addEventListener('keydown', event => {
    if (event.key === 'Escape' && picker.open) {
      event.preventDefault();
      picker.open = false;
      trigger.focus();
    }
    if (event.target === clientSearch && ['ArrowDown', 'Enter'].includes(event.key)) {
      event.preventDefault();
      const firstMatch = clientRows.find(row => !row.hidden);
      if (event.key === 'Enter') firstMatch?.click();
      else firstMatch?.focus();
    }
  });

  function updateSelection() {
    const users = proposal.querySelectorAll('input[name="users"][type="hidden"]').length;
    const servers = serverOptions.querySelectorAll('[name="servers"]:checked').length;
    submit.disabled = !users || !servers;
    if (serverSection.hidden) {
      selection.textContent = 'Select a client to see its servers';
    } else {
      selection.textContent = users && servers ? `${users} selected × ${servers} servers · ${users * servers} pairs` : 'Select users and servers';
    }
  }

  function showServers(client) {
    if (clientInput.value === client.dataset.client) return;
    clientInput.value = client.dataset.client;
    trigger.textContent = client.dataset.client;
    clientRows.forEach(row => row.classList.toggle('selected', row === client));
    const options = document.getElementById(client.dataset.servers);
    serverHeading.textContent = `${client.dataset.client} servers`;
    serverOptions.replaceChildren(options.content.cloneNode(true));
    serverSection.hidden = false;
  }

  clientRows.forEach(row => {
    row.addEventListener('click', () => {
      showServers(row);
      picker.open = false;
      trigger.focus();
      updateSelection();
    });
  });
  proposal.addEventListener('change', updateSelection);
  const restored = clientRows.find(row => row.dataset.client === clientInput.value);
  clientInput.value = '';
  if (restored) showServers(restored);
  updateSelection();
}
