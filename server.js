const express = require('express');
const path = require('path');
const fs = require('fs');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');

const app = express();
const PORT = process.env.PORT || 3000;
const DATA_DIR = path.join(__dirname, 'data');
const USERS_FILE = path.join(DATA_DIR, 'users.json');
const PRODUCTS_FILE = path.join(DATA_DIR, 'products.json');
const SECRET = process.env.JWT_SECRET || 'venturevault_secret';

app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(express.static(path.join(__dirname)));

function ensureDataDir() {
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
  }
  if (!fs.existsSync(USERS_FILE)) {
    fs.writeFileSync(USERS_FILE, JSON.stringify([]));
  }
  if (!fs.existsSync(PRODUCTS_FILE)) {
    fs.writeFileSync(PRODUCTS_FILE, JSON.stringify([]));
  }
}

function readJson(filePath) {
  try {
    const raw = fs.readFileSync(filePath, 'utf-8');
    return JSON.parse(raw || '[]');
  } catch (err) {
    return [];
  }
}

function writeJson(filePath, data) {
  fs.writeFileSync(filePath, JSON.stringify(data, null, 2));
}

function generateToken(user) {
  return jwt.sign({ id: user.id, role: user.role, username: user.username }, SECRET, { expiresIn: '7d' });
}

function authenticate(req, res, next) {
  const authHeader = req.headers.authorization;
  if (!authHeader) return res.status(401).json({ message: 'Missing authorization header' });

  const [, token] = authHeader.split(' ');
  if (!token) return res.status(401).json({ message: 'Token missing' });

  try {
    const payload = jwt.verify(token, SECRET);
    req.user = payload;
    next();
  } catch (err) {
    return res.status(401).json({ message: 'Invalid token' });
  }
}

function requireRole(role) {
  return (req, res, next) => {
    if (!req.user) return res.status(401).json({ message: 'Not authenticated' });
    if (req.user.role !== role) return res.status(403).json({ message: 'Forbidden' });
    next();
  };
}

// Ensure data directory + files exist
ensureDataDir();

// --- Auth ---
app.post('/api/register', (req, res) => {
  const { username, password, role } = req.body;
  if (!username || !password || !role) {
    return res.status(400).json({ message: 'Missing required fields' });
  }

  const users = readJson(USERS_FILE);
  const existing = users.find(u => u.username.toLowerCase() === username.toLowerCase());
  if (existing) {
    return res.status(409).json({ message: 'Username already exists' });
  }

  const hashed = bcrypt.hashSync(password, 10);
  const newUser = {
    id: Date.now(),
    username,
    password: hashed,
    role: role === 'seller' ? 'seller' : 'buyer'
  };
  users.push(newUser);
  writeJson(USERS_FILE, users);

  const token = generateToken(newUser);
  res.json({ token, user: { id: newUser.id, username: newUser.username, role: newUser.role } });
});

app.post('/api/login', (req, res) => {
  const { username, password } = req.body;
  if (!username || !password) {
    return res.status(400).json({ message: 'Missing credentials' });
  }

  const users = readJson(USERS_FILE);
  const user = users.find(u => u.username.toLowerCase() === username.toLowerCase());
  if (!user) return res.status(401).json({ message: 'Invalid username or password' });

  const match = bcrypt.compareSync(password, user.password);
  if (!match) return res.status(401).json({ message: 'Invalid username or password' });

  const token = generateToken(user);
  res.json({ token, user: { id: user.id, username: user.username, role: user.role } });
});

app.get('/api/me', authenticate, (req, res) => {
  res.json({ user: req.user });
});

// --- Products ---
app.get('/api/products', authenticate, (req, res) => {
  const products = readJson(PRODUCTS_FILE);
  const { search, category, sort } = req.query;
  let filtered = products.filter(p => !p.sold);

  if (search) {
    const term = search.toLowerCase();
    filtered = filtered.filter(p => p.name.toLowerCase().includes(term) || p.category.toLowerCase().includes(term) || p.description.toLowerCase().includes(term));
  }
  if (category) {
    filtered = filtered.filter(p => p.category === category);
  }

  if (sort === 'newest') {
    filtered.sort((a, b) => b.createdAt - a.createdAt);
  } else if (sort === 'price-low') {
    filtered.sort((a, b) => a.price - b.price);
  } else if (sort === 'price-high') {
    filtered.sort((a, b) => b.price - a.price);
  }

  res.json(filtered);
});

app.get('/api/my-products', authenticate, requireRole('seller'), (req, res) => {
  const products = readJson(PRODUCTS_FILE);
  const mine = products.filter(p => p.sellerId === req.user.id);
  res.json(mine);
});

app.post('/api/products', authenticate, requireRole('seller'), (req, res) => {
  const { name, category, price, description, image, revenue, team } = req.body;
  if (!name || !category || !price) {
    return res.status(400).json({ message: 'Missing required fields' });
  }

  const products = readJson(PRODUCTS_FILE);
  const newProduct = {
    id: Date.now(),
    sellerId: req.user.id,
    name,
    category,
    price: Number(price),
    description: description || '',
    image: image || '',
    revenue: revenue ? Number(revenue) : 0,
    team: team ? Number(team) : 0,
    featured: false,
    sold: false,
    createdAt: Date.now()
  };

  products.unshift(newProduct);
  writeJson(PRODUCTS_FILE, products);
  res.json(newProduct);
});

app.put('/api/products/:id', authenticate, requireRole('seller'), (req, res) => {
  const productId = Number(req.params.id);
  const products = readJson(PRODUCTS_FILE);
  const product = products.find(p => p.id === productId);
  if (!product) return res.status(404).json({ message: 'Product not found' });
  if (product.sellerId !== req.user.id) return res.status(403).json({ message: 'Forbidden' });

  const { name, category, price, description, image, revenue, team } = req.body;
  if (name) product.name = name;
  if (category) product.category = category;
  if (price) product.price = Number(price);
  if (description) product.description = description;
  if (image) product.image = image;
  if (revenue) product.revenue = Number(revenue);
  if (team) product.team = Number(team);

  writeJson(PRODUCTS_FILE, products);
  res.json(product);
});

app.put('/api/products/:id/mark-sold', authenticate, requireRole('seller'), (req, res) => {
  const productId = Number(req.params.id);
  const products = readJson(PRODUCTS_FILE);
  const productIndex = products.findIndex(p => p.id === productId);
  if (productIndex === -1) return res.status(404).json({ message: 'Product not found' });
  if (products[productIndex].sellerId !== req.user.id) return res.status(403).json({ message: 'Forbidden' });

  products[productIndex].sold = true;
  products[productIndex].soldAt = Date.now();
  writeJson(PRODUCTS_FILE, products);
  res.json({ success: true, product: products[productIndex] });
});

app.delete('/api/products/:id', authenticate, requireRole('seller'), (req, res) => {
  const productId = Number(req.params.id);
  const products = readJson(PRODUCTS_FILE);
  const index = products.findIndex(p => p.id === productId);
  if (index === -1) return res.status(404).json({ message: 'Product not found' });
  if (products[index].sellerId !== req.user.id) return res.status(403).json({ message: 'Forbidden' });

  products.splice(index, 1);
  writeJson(PRODUCTS_FILE, products);
  res.json({ success: true });
});

// --- Checkout / Payments ---
app.post('/api/checkout', authenticate, (req, res) => {
  const { cart, paymentMethod } = req.body;
  if (!Array.isArray(cart) || cart.length === 0) {
    return res.status(400).json({ message: 'Cart is empty' });
  }

  const products = readJson(PRODUCTS_FILE);
  const items = [];

  cart.forEach(item => {
    const product = products.find(p => p.id === item.id);
    if (product && !product.sold) {
      product.sold = true;
      product.soldTo = req.user.id;
      items.push(product);
    }
  });

  writeJson(PRODUCTS_FILE, products);

  const total = items.reduce((sum, item) => sum + item.price, 0);
  const transactionId = `TXN-${Date.now()}-${Math.floor(Math.random() * 10000)}`;

  res.json({
    success: true,
    transactionId,
    paymentMethod,
    total,
    items
  });
});

// Fallback to index.html for client-side routes
app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, 'index.html'));
});

app.listen(PORT, () => {
  console.log(`Server running at http://localhost:${PORT}`);
});