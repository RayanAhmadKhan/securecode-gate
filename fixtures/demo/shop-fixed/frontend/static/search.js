// Product search page, fixed (demo fixture, never run).

async function showResults(term) {
  const response = await fetch("/search?q=" + encodeURIComponent(term));
  const products = await response.json();
  const list = document.getElementById("results");
  list.replaceChildren();
  for (const [id, name, price] of products) {
    const item = document.createElement("li");
    item.dataset.id = id;
    item.textContent = name + " (" + price + ")";
    list.append(item);
  }
}

function refreshCart() {
  fetch("/cart").then((r) => r.json()).then(renderCart);
}

// Refresh the cart badge every 30 s.
setInterval(refreshCart, 30000);
