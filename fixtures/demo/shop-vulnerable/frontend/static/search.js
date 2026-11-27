// Product search page (demo fixture: deliberately vulnerable, never run).

async function showResults(term) {
  const response = await fetch("/search?q=" + encodeURIComponent(term));
  const products = await response.json();
  const list = document.getElementById("results");
  list.innerHTML = "";
  for (const [id, name, price] of products) {
    list.innerHTML += "<li data-id='" + id + "'>" + name + " (" + price + ")</li>";
  }
}

function refreshCart() {
  fetch("/cart").then((r) => r.json()).then(renderCart);
}

// Refresh the cart badge every 30 s.
setInterval("refreshCart()", 30000);
