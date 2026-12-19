const express = require("express");
const path = require("path");
const fs = require("fs");
const crypto = require("crypto");

const app = express();
const port = 3000;
const dataDir = path.join(__dirname, "data");
const usersFile = path.join(dataDir, "users.json");

if (!fs.existsSync(dataDir)) {
  fs.mkdirSync(dataDir);
}
if (!fs.existsSync(usersFile)) {
  fs.writeFileSync(usersFile, "[]");
}

app.use(express.static(path.join(__dirname, "views")));
app.use(express.urlencoded({ extended: true }));
app.use(express.json());

function hashPassword(password, salt) {
  return crypto.scryptSync(password, salt, 32).toString("hex");
}

function verifyPassword(user, password) {
  if (user.salt) {
    return user.password === hashPassword(password, user.salt);
  }
  // This is for any older test accounts made without salt. - Taylor
  return user.password === crypto.createHash("sha256").update(password).digest("hex");
}

function escapeHtml(s) {
  return String(s)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function jsonForScript(value) {
  return JSON.stringify(value).replace(/</g, "\\u003c");
}

function orderHtml(order, index) {
  const items = (order.items || [])
    .map((p) => `${escapeHtml(p.name)} - $${escapeHtml(p.price)}`)
    .join("<br>");
  let button = "";
  if (index !== null) {
    button = `<form method="POST" action="/orders/fulfill">
      <input type="hidden" name="index" value="${index}">
      <button type="submit">Mark Fulfilled</button>
    </form>`;
  }
  return `<div class="order">
    <p><b>Order #${escapeHtml(order.number)}</b></p>
    <p><b>${escapeHtml(order.name)}</b></p>
    <p>${escapeHtml(order.address)}</p>
    <p>${items}</p>
    <p>Total: $${escapeHtml(Number(order.total || 0).toFixed(2))}</p>
    ${button}
  </div>`;
}

function getUsers() {
  return JSON.parse(fs.readFileSync(usersFile, "utf8"));
}

function saveUsers(users) {
  fs.writeFileSync(usersFile, JSON.stringify(users, null, 2));
}

// Replaces any tags made with {} to their supposed value, a good little helper
function renderPage(file, values) {
  let html = fs.readFileSync(path.join(__dirname, "views", file), "utf8");
  for (const key in values) {
    html = html.split("{{" + key + "}}").join(values[key]);
  }
  return html;
}

// little cookie helpers so we know who is logged in
function setCookie(name, value) {
  return name + "=" + encodeURIComponent(value) + "; Path=/; HttpOnly; SameSite=Lax";
}

function getCookies(req) {
  const cookies = {};
  if (!req.headers.cookie) return cookies;
  req.headers.cookie.split(";").forEach((c) => {
    const i = c.indexOf("=");
    cookies[c.slice(0, i).trim()] = decodeURIComponent(c.slice(i + 1));
  });
  return cookies;
}

// Finds the user making the request by the token within their cookie.
function currentUser(req) {
  const token = getCookies(req).token;
  if (!token) return null;
  return getUsers().find((u) => u.token === token) || null;
}

// Registration
app.post("/register", (req, res) => {
  const { username, password } = req.body;
  const users = getUsers();

  if (users.find((u) => u.username === username)) {
    res.redirect("/register.html?error=exists");
    return;
  }

  const salt = crypto.randomBytes(16).toString("hex");
  const user = {
    username,
    password: hashPassword(password, salt),
    salt,
    store: { name: "", products: [] },
    token: crypto.randomBytes(16).toString("hex"),
  };
  users.push(user);
  saveUsers(users);
  res.setHeader("Set-Cookie", setCookie("token", user.token));
  res.redirect("/store-name.html");
});

// Login
app.post("/login", (req, res) => {
  const { username, password } = req.body;
  const users = getUsers();
  const user = users.find((u) => u.username === username);

  if (!user || !verifyPassword(user, password)) {
    res.redirect("/login.html");
    return;
  }

  if (!user.salt) {
    user.salt = crypto.randomBytes(16).toString("hex");
    user.password = hashPassword(password, user.salt);
  }

  user.token = crypto.randomBytes(16).toString("hex");
  saveUsers(users);
  res.setHeader("Set-Cookie", setCookie("token", user.token));
  if (!user.store || !user.store.name) {
    res.redirect("/store-name.html");
    return;
  }
  res.redirect("/dashboard");
});

// Saves the stores name
// Todo: Make this editable even after signup
app.post("/store-name", (req, res) => {
  const user = currentUser(req);
  if (!user) {
    res.redirect("/login.html");
    return;
  }

  const name = (req.body.storeName || "").trim();

  if (name.length < 3 || name.length > 30) {
    res.redirect("/store-name.html?error=length");
    return;
  }

  const users = getUsers();
  const u = users.find((x) => x.username === user.username);
  if (!u.store) u.store = { name: "", products: [] };
  u.store.name = name;
  saveUsers(users);
  res.redirect("/dashboard");
});

// Shows the dashboard page
app.get("/dashboard", (req, res) => {
  const user = currentUser(req);
  if (!user) {
    res.redirect("/login.html");
    return;
  }

  const store = user.store || { name: "", products: [] };
  if (!store.name) {
    res.redirect("/store-name.html");
    return;
  }
  const viewLink = store.name
    ? `<a href="/stores/${encodeURIComponent(store.name)}">View Store</a>`
    : "";

  res.send(
    renderPage("dashboard.html", {
      storeName: escapeHtml(store.name || "Store"),
      viewLink,
    })
  );
});

// Shows the product page
app.get("/dashboard/products", (req, res) => {
  const user = currentUser(req);
  if (!user) {
    res.redirect("/login.html");
    return;
  }

  const store = user.store || { name: "", products: [] };
  if (!store.name) {
    res.redirect("/store-name.html");
    return;
  }

  const list = store.products
    .map((p, i) => {
      return `<li>${escapeHtml(p.name)} - $${escapeHtml(p.price)}
        <form method="POST" action="/products/remove" style="display:inline">
          <input type="hidden" name="index" value="${i}">
          <button type="submit">Remove</button>
        </form></li>`;
    })
    .join("");

  res.send(
    renderPage("products.html", {
      storeName: escapeHtml(store.name),
      productList: list || "<li>No products yet</li>",
    })
  );
});

// Shows the orders page
app.get("/dashboard/orders", (req, res) => {
  const user = currentUser(req);
  if (!user) {
    res.redirect("/login.html");
    return;
  }

  const store = user.store || { name: "", products: [] };
  if (!store.name) {
    res.redirect("/store-name.html");
    return;
  }

  const orders = store.orders || [];
  orders.forEach((o, i) => {
    if (!o.number) o.number = i + 1;
  });
  let unfulfilled = "";
  let fulfilled = "";
  orders.forEach((o, i) => {
    if (o.fulfilled) {
      fulfilled += orderHtml(o, null);
    } else {
      unfulfilled += orderHtml(o, i);
    }
  });

  res.send(
    renderPage("orders.html", {
      storeName: escapeHtml(store.name),
      unfulfilled: unfulfilled || "<p>No orders yet</p>",
      fulfilled: fulfilled || "<p>No fulfilled orders yet</p>",
    })
  );
});

// Fulfills an order
app.post("/orders/fulfill", (req, res) => {
  const user = currentUser(req);
  if (!user) {
    res.redirect("/login.html");
    return;
  }

  const users = getUsers();
  const u = users.find((x) => x.username === user.username);
  if (!u.store) u.store = { name: "", products: [] };
  if (!u.store.orders) u.store.orders = [];
  const order = u.store.orders[Number(req.body.index)];
  if (order) order.fulfilled = true;
  saveUsers(users);
  res.redirect("/dashboard/orders");
});

// Store owner adding a product
app.post("/products/add", (req, res) => {
  const user = currentUser(req);
  if (!user) {
    res.redirect("/login.html");
    return;
  }

  const users = getUsers();
  const u = users.find((x) => x.username === user.username);
  if (!u.store) u.store = { name: "", products: [] };
  u.store.products.push({ name: req.body.name, price: req.body.price, image: req.body.image || "" });
  saveUsers(users);
  res.redirect("/dashboard/products");
});

// Store owner removing a product
app.post("/products/remove", (req, res) => {
  const user = currentUser(req);
  if (!user) {
    res.redirect("/login.html");
    return;
  }

  const users = getUsers();
  const u = users.find((x) => x.username === user.username);
  if (!u.store) u.store = { name: "", products: [] };
  u.store.products.splice(Number(req.body.index), 1);
  saveUsers(users);
  res.redirect("/dashboard/products");
});

// Store owner getting their current store design for editing
app.get("/api/store", (req, res) => {
  const user = currentUser(req);
  if (!user) {
    res.status(401).json({});
    return;
  }

  const store = user.store || { name: "", products: [] };
  res.json({
    sections: store.sections || [],
    products: store.products || [],
    locked: store.locked || false,
  });
});

// Store owner saving their new design
app.post("/api/sections", (req, res) => {
  const user = currentUser(req);
  if (!user) {
    res.status(401).json({});
    return;
  }

  const users = getUsers();
  const u = users.find((x) => x.username === user.username);
  if (!u.store) u.store = { name: "", products: [] };
  u.store.sections = req.body.sections || [];
  saveUsers(users);
  res.json({ ok: true });
});

// Owner locking their store
app.post("/api/lock", (req, res) => {
  const user = currentUser(req);
  if (!user) {
    res.status(401).json({});
    return;
  }

  const users = getUsers();
  const u = users.find((x) => x.username === user.username);
  if (!u.store) u.store = { name: "", products: [] };
  u.store.locked = !!req.body.locked;
  saveUsers(users);
  res.json({ ok: true });
});

// This builds the store page from the design the store owner made.
app.get("/stores/:storeName", (req, res) => {
  const users = getUsers();
  const owner = users.find((u) => u.store && u.store.name === req.params.storeName);

  if (!owner) {
    res.status(404).send("Store not found");
    return;
  }

  const me = currentUser(req);
  const isOwner = me && me.username === owner.username;

  if (owner.store.locked && !isOwner) {
    res.status(403).send("This store is locked");
    return;
  }

  // Loops through each section, finds out what kind it is, and then builds the HTML.
  let content = "";
  (owner.store.sections || []).forEach((s) => {
    if (s.type === "title") {
      content += `<h1>${escapeHtml(s.text)}</h1>`;
    } else if (s.type === "description") {
      content += `<p>${escapeHtml(s.text)}</p>`;
    } else if (s.type === "spacer") {
      content += `<div style="height:${Number(s.height) || 0}px"></div>`;
    } else if (s.type === "products") {
      const items = (owner.store.products || [])
        .map((p, i) => {
          const img = p.image ? `<img src="${escapeHtml(p.image)}" width="100"><br>` : "";
          return `<li>${img}${escapeHtml(p.name)} - $${escapeHtml(p.price)} <button onclick="addToCart(${i})">Add to Cart</button></li>`;
        })
        .join("");
      content += `<ul class="products">${items || "<li>No products yet</li>"}</ul>`;
    }
  });

  res.send(
    renderPage("store.html", {
      storeName: escapeHtml(owner.store.name),
      storeUrl: encodeURIComponent(owner.store.name),
      content: content || "<p>This store is empty.</p>",
      productsJson: jsonForScript(owner.store.products || []),
      storeNameJson: jsonForScript(owner.store.name),
    })
  );
});

// Cart page
app.get("/stores/:storeName/cart", (req, res) => {
  const users = getUsers();
  const owner = users.find((u) => u.store && u.store.name === req.params.storeName);

  if (!owner) {
    res.status(404).send("Store not found");
    return;
  }

  const me = currentUser(req);
  const isOwner = me && me.username === owner.username;

  if (owner.store.locked && !isOwner) {
    res.status(403).send("This store is locked");
    return;
  }

  res.send(
    renderPage("cart.html", {
      storeName: escapeHtml(owner.store.name),
      storeUrl: encodeURIComponent(owner.store.name),
      storeNameJson: jsonForScript(owner.store.name),
    })
  );
});

// Checkout page
app.get("/stores/:storeName/checkout", (req, res) => {
  const users = getUsers();
  const owner = users.find((u) => u.store && u.store.name === req.params.storeName);

  if (!owner) {
    res.status(404).send("Store not found");
    return;
  }

  const me = currentUser(req);
  const isOwner = me && me.username === owner.username;

  if (owner.store.locked && !isOwner) {
    res.status(403).send("This store is locked");
    return;
  }

  res.send(
    renderPage("checkout.html", {
      storeName: escapeHtml(owner.store.name),
      storeUrl: encodeURIComponent(owner.store.name),
      storeNameJson: jsonForScript(owner.store.name),
    })
  );
});

// Checkout page
app.post("/stores/:storeName/checkout", (req, res) => {
  const users = getUsers();
  const owner = users.find((u) => u.store && u.store.name === req.params.storeName);

  if (!owner) {
    res.status(404).send("Store not found");
    return;
  }

  const me = currentUser(req);
  const isOwner = me && me.username === owner.username;

  if (owner.store.locked && !isOwner) {
    res.status(403).send("This store is locked");
    return;
  }

  let cart = [];
  try {
    cart = JSON.parse(req.body.cart || "[]");
  } catch (e) {
    cart = [];
  }

  const { name, country, state, city, address, zip } = req.body;

  if (
    !Array.isArray(cart) ||
    cart.length === 0 ||
    !name ||
    !country ||
    !state ||
    !city ||
    !address ||
    !zip
  ) {
    res.redirect("/stores/" + encodeURIComponent(owner.store.name) + "/checkout");
    return;
  }

  const items = cart.map((p) => ({ name: String(p.name || ""), price: Number(p.price) || 0 }));
  const total = Math.round(items.reduce((sum, p) => sum + p.price, 0) * 100) / 100;

  if (!owner.store.orders) owner.store.orders = [];
  if (!owner.store.nextOrderNumber) owner.store.nextOrderNumber = owner.store.orders.length;
  owner.store.nextOrderNumber += 1;
  const orderNumber = owner.store.nextOrderNumber;

  owner.store.orders.push({
    number: orderNumber,
    name,
    address: `${address}, ${city}, ${state} ${zip}, ${country}`,
    items,
    total,
    fulfilled: false,
  });
  saveUsers(users);

  res.send(
    renderPage("order-placed.html", {
      storeName: escapeHtml(owner.store.name),
      storeUrl: encodeURIComponent(owner.store.name),
      storeNameJson: jsonForScript(owner.store.name),
      orderNumber: escapeHtml(orderNumber),
    })
  );
});

app.listen(port, () => {
  console.log(`Shipify v1.0.0 running at http://localhost:${port}`);
});
