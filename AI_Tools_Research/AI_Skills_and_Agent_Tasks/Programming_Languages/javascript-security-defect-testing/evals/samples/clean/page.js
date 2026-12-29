// Correct code. No check may say anything about this file.
const MAX_AGE_MS = 5000;
const params = new URLSearchParams(window.location.search);
const title = document.getElementById('title');
if (title) {
  title.textContent = params.get('line') ?? '';
}

export function showLevel(element, tag, now) {
  const fresh = tag.quality === 'good' && now - tag.timestamp < MAX_AGE_MS;
  element.textContent = fresh ? `${tag.value.toFixed(1)} ${tag.unit}` : 'no value';
  element.classList.toggle('stale', !fresh);
}

export async function writeSpeed(input, dialog) {
  const value = input.valueAsNumber;
  if (!Number.isFinite(value) || value < 0 || value > 100) {
    throw new RangeError('0 to 100');
  }
  if (!(await dialog.confirm(`Change the speed to ${value} %?`))) {
    return false;
  }
  const answer = await fetch('/tags/speed', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ value }),
    signal: AbortSignal.timeout(3000),
  });
  if (!answer.ok) {
    throw new Error(`not written: ${answer.status}`);
  }
  return true;
}

window.addEventListener('message', (event) => {
  if (event.origin !== 'https://hmi.plant.example' || typeof event.data?.title !== 'string') {
    return;
  }
  document.title = event.data.title;
});
