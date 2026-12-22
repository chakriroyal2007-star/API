async function loadContact() {
  const response = await fetch('./project-info.json');
  if (!response.ok) return;
  const { author, email, repository } = await response.json();
  if (!email && !repository) return;
  if (author) document.getElementById('author').textContent = author;
  if (email && /^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) {
    const link = document.getElementById('email');
    link.href = 'mailto:' + encodeURIComponent(email).replace('%40', '@');
    link.hidden = false;
  }
  if (repository?.startsWith('https://')) {
    const link = document.getElementById('repository');
    link.href = repository;
    link.hidden = false;
  }
  if (!document.getElementById('email').hidden || !document.getElementById('repository').hidden) {
    document.getElementById('contact').hidden = false;
    document.getElementById('contact-nav').hidden = false;
  }
}
loadContact().catch(() => {});
