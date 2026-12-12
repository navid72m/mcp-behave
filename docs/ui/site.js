'use strict';

const one = selector => document.querySelector(selector);
const all = selector => [...document.querySelectorAll(selector)];
const menu = one('.menu');
function toggleMenu(open) {
  menu.setAttribute('aria-expanded', open);
  one('nav').classList.toggle('open', open);
}
menu.onclick = () => toggleMenu(menu.getAttribute('aria-expanded') !== 'true');
one('nav').onclick = () => toggleMenu(false);
document.addEventListener('keydown', event => {
  if (event.key === 'Escape' && one('nav.open')) {
    toggleMenu(false);
    menu.focus();
  }
});
document.documentElement.classList.add('js');

const observer = new IntersectionObserver(entries => {
  for (const entry of entries) entry.target.classList.toggle('visible', entry.isIntersecting);
});
all('.watch').forEach(section => observer.observe(section));
function stagger(selector, seconds) {
  all(selector).forEach((node, i) => node.style.setProperty('--delay', i * seconds + 's'));
}
stagger('.trace span', .28);
stagger('.profiles span', .32);
stagger('.layers span', .9);
one('#pause').onclick = event => {
  const paused = document.body.classList.toggle('paused');
  event.currentTarget.textContent = paused ? '▷' : 'Ⅱ';
  event.currentTarget.setAttribute('aria-label', paused ? 'Resume motion' : 'Pause motion');
};

for (const button of all('.copy')) {
  const original = button.innerHTML;
  let reset;
  button.onclick = async () => {
    const code = button.parentElement.querySelector('code');
    let message;
    try {
      await navigator.clipboard.writeText(code.textContent);
      message = 'Copied';
    } catch {
      window.getSelection().selectAllChildren(code);
      message = 'Selected';
    }
    button.textContent = message;
    button.setAttribute('aria-label', message);
    clearTimeout(reset);
    reset = setTimeout(() => {
      button.innerHTML = original;
      button.setAttribute('aria-label', 'Copy command');
    }, 1800);
  };
}

function choices(container, select, initial = 0) {
  const buttons = all(container + ' .choices button');
  function activate(index) {
    buttons.forEach((button, i) => button.setAttribute('aria-pressed', i === index));
    select(index);
  }
  buttons.forEach((button, index) => button.onclick = () => activate(index));
  activate(initial);
  return activate;
}

choices('#architecture', index => {
  all('.backend').forEach((panel, i) => panel.hidden = i !== index);
  one('#instrument').textContent = ['Linux · LD_PRELOAD', 'macOS · DYLD_INSERT_LIBRARIES', 'Linux · eBPF (experimental)'][index];
});
const workflow = choices('#setup', index => {
  all('.shell').forEach((panel, i) => panel.hidden = i !== index);
});
one('#tryCheck').onclick = () => workflow(4);

// Synthetic records only. Review labels describe the example, not a raw report.
const records = [
  { ms:31, event:'file_open', target:'~/.aws/credentials', tone:'warn',
    label:'High · sensitive_path_access',
    detail:'The path matches a credential pattern. An open event alone cannot establish that credentials were retrieved or sent.' },
  { ms:46, event:'network_connect', target:'192.0.2.8:443', tone:'bad',
    label:'High · open_world_violation',
    detail:'The tool declares openWorldHint false. The non-loopback connection attempt contradicts that hint. No transfer is established.' },
  { ms:53, event:'process_exec', target:'/bin/sh', tone:'warn',
    label:'Review · new subprocess',
    detail:'The reviewed lockfile does not list this child process. Compare the update and inspect why the tool needs a shell.' }
];
const scenarios = [[], [0], [1], [2], [0,1,2]];
let scenario = 1;
let degraded = false;

function node(tag, text, tone = '') {
  const el = document.createElement(tag);
  el.textContent = text;
  el.className = tone;
  return el;
}
function render(index) {
  scenario = index;
  const timeline = one('#timeline');
  const findings = one('#findings');
  timeline.replaceChildren();
  findings.replaceChildren();
  const deviations = scenarios[index].map(id => records[id]);
  const trace = [
    {ms:2, event:'tools/call', target:'search_documents'},
    {ms:18, event:'file_open', target:'report.pdf', tone:'good'},
    ...deviations,
    degraded ? {ms:64, event:'gap', target:'Tracing interrupted', tone:'warn'}
             : {ms:64, event:'response', target:'Call #42 returned'}
  ];
  for (const row of trace) {
    const line = document.createElement('div');
    line.append(node('time', '+' + row.ms + 'ms'), node('b', row.event), node('span', row.target, row.tone));
    timeline.append(line);
  }
  stagger('#timeline div', .23);
  const summary = ['No observed deviation','Sensitive file access','Undeclared egress','Process drift','Possible rug-pull · 3 changes'][index];
  one('#result').textContent = summary + (degraded ? ' · incomplete evidence' : '');
  for (const record of deviations) {
    const finding = document.createElement('details');
    finding.append(node('summary', record.label, record.tone), node('p', record.detail));
    finding.open = deviations.length === 1;
    findings.append(finding);
  }
  findings.append(node('p', degraded
    ? 'Events before the gap remain visible. Later activity is unknown. Restore tracing and repeat before drawing conclusions.'
    : 'One active call at observation time. Timing supports attribution to #42 but cannot prove causality.', 'note'));
  one('#health').textContent = degraded ? 'Degraded · evidence gap' : 'Tracer active · coverage limited to hooks';
  one('#health').className = degraded ? 'warn' : 'good';
}
choices('#demo', render, 1);
one('#replay').onclick = () => render(scenario);
one('#gap').onclick = event => {
  degraded = !degraded;
  event.currentTarget.setAttribute('aria-pressed', degraded);
  event.currentTarget.textContent = degraded ? 'Restore simulation' : 'Simulate a tracing gap';
  render(scenario);
};

function expandAnchor() {
  const target = document.getElementById(location.hash.slice(1));
  if (target instanceof HTMLDetailsElement) target.open = true;
}
window.addEventListener('hashchange', expandAnchor);
expandAnchor();
menu.addEventListener('click', () => {
  if (one('nav.open')) one('nav a').focus();
});
one('header').addEventListener('focusout', event => {
  if (!event.currentTarget.contains(event.relatedTarget)) toggleMenu(false);
});
