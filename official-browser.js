'use strict';

const OfficialBrowser = (() => {
  const publishers = new Map([['openai/skills', 'OpenAI'], ['anthropics/skills', 'Anthropic']]);

  // Navigation is built solely from validated catalog coordinates, never the search field.
  function folderUrl({ repo, revision, path }) {
    if (!publishers.has(repo) || !/^[0-9a-f]{40}$/.test(revision)
        || !/^skills\/(?:\.(?:curated|system)\/)?[a-z0-9][a-z0-9_-]*$/i.test(path)) {
      throw Error('Invalid official catalog entry');
    }
    return 'https://github.com/' + repo + '/tree/' + revision + '/' + path;
  }

  function search(catalog, input, selected = '') {
    const text = input.normalize('NFKC').trim().toLowerCase();
    const terms = text.split(/\s+/).map(term => term
      .replace(/^(?:https?:\/\/)?(?:www\.)?github\.com\//, '')
      .replace(/^([^/?#]+\/[^/?#]+)[/?#].*$/, '$1')
      .replace(/\.git$/, ''));
    return catalog.filter(item => {
      if (selected && selected !== item.repo) return false;
      const words = (item.name + ' ' + item.repo).toLowerCase();
      return terms.every(term => words.includes(term));
    }).sort((a, b) => Number(b.name === text) - Number(a.name === text)
      || a.name.localeCompare(b.name, 'en') || a.repo.localeCompare(b.repo, 'en')
      || a.path.localeCompare(b.path, 'en'));
  }

  function mount(catalog) {
    const el = id => document.getElementById(id);
    const input = el('official-search');
    const list = el('official-entries');
    const reset = el('official-reset');
    const filters = el('official-types');
    let selected = '';
    el('official-total').textContent = catalog.length + '개';
    for (const [repo, label] of [['', '전체'], ...publishers]) {
      const button = document.createElement('button');
      const count = document.createElement('span');
      count.textContent = catalog.filter(item => !repo || item.repo === repo).length;
      button.dataset.repo = repo;
      button.append(label, count);
      button.addEventListener('click', () => {
        selected = repo;
        render();
      });
      filters.append(button);
    }

    function row(item) {
      const li = el('official-entry').content.firstElementChild.cloneNode(true);
      const link = li.querySelector('a');
      const section = item.path.split('/').slice(1, -1).join('/');
      const location = section ? item.repo + ' · ' + section : item.repo;
      link.href = folderUrl(item);
      link.setAttribute('aria-label', item.name + ' · ' + location + ' · GitHub에서 열기 (새 탭)');
      link.querySelector('strong').textContent = item.name;
      link.querySelector('small').textContent = location;
      return li;
    }

    function render() {
      const items = search(catalog, input.value, selected);
      for (const button of filters.children) {
        button.setAttribute('aria-pressed', String(button.dataset.repo === selected));
      }
      reset.hidden = !input.value && !selected;
      el('official-matches').textContent = '공식 스킬 ' + items.length + '개';
      el('official-empty').hidden = items.length > 0;
      list.hidden = items.length === 0;
      list.replaceChildren(...items.map(row));
      list.scrollTop = 0;
    }
    input.addEventListener('input', render);
    reset.addEventListener('click', () => {
      selected = '';
      input.value = '';
      render();
      input.focus();
    });
    render();
  }

  return { folderUrl, search, mount };
})();

if (typeof module !== 'undefined') module.exports = OfficialBrowser;
else OfficialBrowser.mount(SKILL_CATALOG);
