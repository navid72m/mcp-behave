'use strict';

const form = document.querySelector('form');
const statusBox = document.querySelector('#status-container');
const address = document.querySelector('#mail').href;
function answers() {
  const fields = new FormData(form);
  return {
    Role: fields.get('role'),
    Rating: fields.get('rating'),
    Environments: fields.getAll('tracers').join(', '),
    Priorities: fields.getAll('features').join(', '),
    Experience: document.querySelector('#feedback-experience').value,
    Bugs: document.querySelector('#feedback-bugs').value
  };
}
function markdown() {
  return Object.entries(answers()).map(([key,value]) => '**' + key + '**\n' + (value || '—')).join('\n\n');
}
form.onsubmit = async event => {
  event.preventDefault();
  const send = form.querySelector('[type=submit]');
  send.disabled = true;
  statusBox.textContent = 'Sending…';
  try {
    const response = await fetch('https://formsubmit.co/ajax/' + address.slice(7), {
      method: 'POST',
      headers: {'Content-Type':'application/json', Accept:'application/json'},
      body: JSON.stringify({
        ...answers(),
        _subject:'mcp-behave feedback',
        Respondent_Email: document.querySelector('#feedback-contact-email').value
      })
    });
    if (!response.ok || String((await response.json()).success) !== 'true') throw Error();
    statusBox.textContent = 'Feedback accepted by FormSubmit.';
  } catch {
    statusBox.textContent = 'Submission could not be confirmed. Try your email app or copy Markdown.';
  } finally {
    send.disabled = false;
  }
};
document.querySelector('#mail').onclick = event => {
  event.currentTarget.href = address + '?subject=mcp-behave%20feedback&body=' + encodeURIComponent(markdown());
};
document.querySelector('#issue').onclick = () => {
  if (!form.reportValidity()) return;
  const params = new URLSearchParams({title:'[Feedback] ' + answers().Role, body:markdown(), labels:'feedback,community-survey'});
  window.open('https://github.com/navid72m/mcp-behave/issues/new?' + params, '_blank', 'noopener');
};
document.querySelector('#copy').onclick = async () => {
  try {
    await navigator.clipboard.writeText(markdown());
    statusBox.textContent = 'Copied Markdown.';
  } catch {
    statusBox.textContent = markdown();
  }
};
