const express = require('express');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { MongoClient, ObjectId } = require('mongodb');
const nodemailer = require('nodemailer');
require('dotenv').config();
const axios = require("axios");

const app = express();
const PORT = process.env.PORT || 5000;

app.use(cors({
  origin: "http://localhost:3000", // frontend URL
  credentials: true, // allow cookies/auth headers
}));

app.use(express.json());

// MongoDB connection
const uri = process.env.MONGODB_URI;
const client = new MongoClient(uri);

let db;
let usersCollection;

async function connectToMongoDB() {
  try {
    await client.connect();
    db = client.db('e-system');
    usersCollection = db.collection('users');
    console.log('Connected to MongoDB');
  } catch (error) {
    console.error('MongoDB connection error:', error);
  }
}

connectToMongoDB();

// Email transporter
const transporter = nodemailer.createTransport({
  host: "smtp.gmail.com",
  port: 465,
  secure: true,
  auth: {
    user: process.env.EMAIL_USER,
    pass: process.env.EMAIL_PASS,
  },
});

// Generate JWT token
const generateToken = (userId, email, role) => {
  return jwt.sign({ userId, email, role }, process.env.JWT_SECRET, {
    expiresIn: '7d',
  });
};

// Generate random code function
const generateVerificationCode = () => {
  return Math.floor(100000 + Math.random() * 900000).toString();
};

// Verify JWT token middleware
const authenticateToken = async (req, res, next) => {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1];

  if (!token) {
    return res.status(401).json({ message: 'Access token required' });
  }

  try {
    const decoded = jwt.verify(token, process.env.JWT_SECRET);
    const user = await usersCollection.findOne({ _id: new ObjectId(decoded.userId) });

    if (!user) {
      return res.status(403).json({ message: 'Invalid token' });
    }

    req.user = user;
    next();
  } catch (error) {
    return res.status(403).json({ message: 'Invalid or expired token' });
  }
};

// Check role middleware
const requireRole = (role) => {
  return (req, res, next) => {
    if (req.user.role !== role) {
      return res.status(403).json({ message: 'Insufficient permissions' });
    }
    next();
  };
};

// Default route (for browser check)
app.get('/', (req, res) => {
  res.send(`Server is running...on ${req.socket.localPort}`);
});

// Routes

// =========================================
// bKash Token Caching
// =========================================
let bkashToken = null;
let tokenExpiry = null;

async function generateBkashToken() {
  try {
    if (bkashToken && Date.now() < tokenExpiry) return bkashToken;

    if (!process.env.BKASH_BASE_URL) {
      console.log("❌ ERROR: BKASH_BASE_URL missing in .env");
      throw new Error("BKASH_BASE_URL missing");
    }

    const url = `${process.env.BKASH_BASE_URL}/tokenized/checkout/token/grant`;

    const response = await axios.post(
      url,
      {
        app_key: process.env.BKASH_CHECKOUT_URL_APP_KEY,
        app_secret: process.env.BKASH_CHECKOUT_URL_APP_SECRET,
      },
      {
        headers: {
          username: process.env.BKASH_CHECKOUT_URL_USER_NAME,
          password: process.env.BKASH_CHECKOUT_URL_PASSWORD,
          "Content-Type": "application/json",
        },
      }
    );

    if (!response.data.id_token) {
      console.log("❌ TOKEN ERROR:", response.data);
      throw new Error("Token missing");
    }

    bkashToken = response.data.id_token;
    tokenExpiry = Date.now() + response.data.expires_in * 1000;

    console.log("✅ NEW BKASH TOKEN:", bkashToken);
    return bkashToken;
  } catch (err) {
    console.log("bKash Token ERROR:", err.response?.data || err);
    throw new Error("Failed to generate token");
  }
}

// =========================================
// Create Payment
// =========================================
app.post("/api/make-payment", async (req, res) => {
  try {
    const token = await generateBkashToken();

    const response = await axios.post(
      `${process.env.BKASH_BASE_URL}/tokenized/checkout/create`,
      {
        mode: "0011",
        payerReference: req.body.phone || "01700000000",
        callbackURL: "http://localhost:5000/api/bkash-callback",
        merchantAssociationInfo: "MI05",
        currency: "BDT",
        amount: "500",
        intent: "sale",
      },
      {
        headers: {
          authorization: token,
          "x-app-key": process.env.BKASH_CHECKOUT_URL_APP_KEY,
          "Content-Type": "application/json",
        },
      }
    );

    return res.json({ url: response.data.bkashURL });
  } catch (err) {
    console.log("CREATE PAYMENT ERROR:", err.response?.data || err);
    return res.status(500).json({ error: "Payment creation failed" });
  }
});

// =========================================
// Execute Payment (Callback)
// =========================================
app.get("/api/bkash-callback", async (req, res) => {
  try {
    const { paymentID, status } = req.query;

    if (status === "cancel") return res.send("Payment Cancelled!");
    if (status === "failure") return res.send("Payment Failed!");

    const token = await generateBkashToken();

    const execute = await axios.post(
      `${process.env.BKASH_BASE_URL}/tokenized/checkout/execute`,
      { paymentID },
      {
        headers: {
          authorization: token,
          "x-app-key": process.env.BKASH_CHECKOUT_URL_APP_KEY,
        },
      }
    );

    return res.json({
      message: "Payment Successful!",
      data: execute.data,
    });
  } catch (err) {
    console.log("EXECUTE ERROR:", err.response?.data || err);
    return res.status(500).send("Payment Execution Failed");
  }
});



// Sign up
app.post('/api/signup', async (req, res) => {
  try {
    const { email, password, name, role = 'user' } = req.body;

    const existingUser = await usersCollection.findOne({ email });
    if (existingUser) {
      return res.status(400).json({ message: 'User already exists' });
    }

    const hashedPassword = await bcrypt.hash(password, 12);
    const verificationCode = generateVerificationCode();
    const verificationCodeExpires = new Date(Date.now() + 10 * 60 * 1000); // 10 minutes

    const newUser = {
      email,
      password: hashedPassword,
      name,
      role,
      isVerified: false,
      verificationCode,
      verificationCodeExpires,
      createdAt: new Date(),
    };

    const result = await usersCollection.insertOne(newUser);

    // Send verification code via email
    await transporter.sendMail({
      from: process.env.EMAIL_USER,
      to: email,
      subject: 'Verify your email - Verification Code',
      html: `
        <h2>Email Verification</h2>
        <p>Your verification code is: <strong>${verificationCode}</strong></p>
        <p>This code will expire in 10 minutes.</p>
      `,
    });

    res.status(201).json({
      message: 'User created. Please check your email for the verification code.',
      userId: result.insertedId
    });
  } catch (error) {
    console.error('Signup error:', error);
    res.status(500).json({ message: 'Server error' });
  }
});

// Verify email code
app.post('/api/verify-email-code', async (req, res) => {
  try {
    const { userId, code } = req.body;

    if (!userId || !code) {
      return res.status(400).json({ message: 'User ID and verification code are required' });
    }

    const user = await usersCollection.findOne({ 
      _id: new ObjectId(userId),
      verificationCode: code
    });

    if (!user) {
      return res.status(400).json({ message: 'Invalid verification code' });
    }

    // Check if code has expired
    if (user.verificationCodeExpires < new Date()) {
      return res.status(400).json({ message: 'Verification code has expired' });
    }

    // Verify the user
    await usersCollection.updateOne(
      { _id: user._id },
      { 
        $set: { isVerified: true },
        $unset: { verificationCode: "", verificationCodeExpires: "" }
      }
    );

    res.json({ message: 'Email verified successfully. You can now sign in.' });
  } catch (error) {
    console.error('Email verification error:', error);
    res.status(500).json({ message: 'Server error during verification' });
  }
});

// Resend verification code
app.post('/api/resend-verification', async (req, res) => {
  try {
    const { userId } = req.body;

    if (!userId) {
      return res.status(400).json({ message: 'User ID is required' });
    }

    const user = await usersCollection.findOne({ 
      _id: new ObjectId(userId)
    });

    if (!user) {
      return res.status(400).json({ message: 'User not found' });
    }

    if (user.isVerified) {
      return res.status(400).json({ message: 'User is already verified' });
    }

    const verificationCode = generateVerificationCode();
    const verificationCodeExpires = new Date(Date.now() + 10 * 60 * 1000); // 10 minutes

    await usersCollection.updateOne(
      { _id: user._id },
      { 
        $set: { 
          verificationCode,
          verificationCodeExpires
        }
      }
    );

    // Send verification code via email
    await transporter.sendMail({
      from: process.env.EMAIL_USER,
      to: user.email,
      subject: 'New Verification Code',
      html: `
        <h2>New Verification Code</h2>
        <p>Your new verification code is: <strong>${verificationCode}</strong></p>
        <p>This code will expire in 10 minutes.</p>
      `,
    });

    res.json({ message: 'Verification code sent successfully.' });
  } catch (error) {
    console.error('Resend verification error:', error);
    res.status(500).json({ message: 'Server error' });
  }
});

// Request password reset
app.post('/api/forgot-password', async (req, res) => {
  try {
    const { email } = req.body;
    if (!email) return res.status(400).json({ message: 'Email is required' });

    const user = await usersCollection.findOne({ email });
    if (!user) return res.status(404).json({ message: 'User not found' });

    const resetCode = generateVerificationCode();
    const resetCodeExpires = new Date(Date.now() + 10 * 60 * 1000); // 10 minutes

    await usersCollection.updateOne(
      { _id: user._id },
      { $set: { resetCode, resetCodeExpires } }
    );

    // Send reset code via email
    await transporter.sendMail({
      from: process.env.EMAIL_USER,
      to: email,
      subject: 'Password Reset Code',
      html: `
        <h2>Password Reset</h2>
        <p>Your password reset code is: <strong>${resetCode}</strong></p>
        <p>This code will expire in 10 minutes.</p>
      `,
    });

    res.json({ message: 'Password reset code sent to your email.' });
  } catch (error) {
    console.error('Forgot password error:', error);
    res.status(500).json({ message: 'Server error' });
  }
});

// Verify reset code
app.post('/api/verify-reset-code', async (req, res) => {
  try {
    const { email, code } = req.body;
    if (!email || !code) return res.status(400).json({ message: 'Email and code are required' });

    const user = await usersCollection.findOne({ email, resetCode: code });
    if (!user) return res.status(400).json({ message: 'Invalid code' });

    if (user.resetCodeExpires < new Date()) {
      return res.status(400).json({ message: 'Reset code has expired' });
    }

    res.json({ message: 'Code verified successfully' });
  } catch (error) {
    console.error('Verify reset code error:', error);
    res.status(500).json({ message: 'Server error' });
  }
});

// Reset password
app.post('/api/reset-password', async (req, res) => {
  try {
    const { email, code, newPassword } = req.body;
    if (!email || !code || !newPassword) {
      return res.status(400).json({ message: 'Email, code, and new password are required' });
    }

    const user = await usersCollection.findOne({ email, resetCode: code });
    if (!user) return res.status(400).json({ message: 'Invalid code' });

    if (user.resetCodeExpires < new Date()) {
      return res.status(400).json({ message: 'Reset code has expired' });
    }

    const hashedPassword = await bcrypt.hash(newPassword, 12);

    await usersCollection.updateOne(
      { _id: user._id },
      { 
        $set: { password: hashedPassword },
        $unset: { resetCode: "", resetCodeExpires: "" }
      }
    );

    res.json({ message: 'Password has been reset successfully' });
  } catch (error) {
    console.error('Reset password error:', error);
    res.status(500).json({ message: 'Server error' });
  }
});



// Sign in
app.post("/api/signin", async (req, res) => {
  try {
    const { email, password } = req.body;
    const user = await usersCollection.findOne({ email });

    if (!user) {
      return res.status(400).json({ message: "Invalid credentials" });
    }

    if (!user.isVerified) {
      return res.status(400).json({ message: "Please verify your email first" });
    }

    const isPasswordValid = await bcrypt.compare(password, user.password);
    if (!isPasswordValid) {
      return res.status(400).json({ message: "Invalid credentials" });
    }

    // 🔒 Check if employee is locked
    if (user.employmentType === "Locked") {
      const token = generateToken(user._id.toString(), user.email, user.role);
      return res.status(200).json({
        locked: true,
        token,
        user: {
          id: user._id,
          email: user.email,
          name: user.name,
          role: user.role,
        },
        message: "Your account is locked. Please contact HR.",
      });
    }

    // ✅ Normal login
    const token = generateToken(user._id.toString(), user.email, user.role);
    res.json({
      token,
      user: {
        id: user._id,
        email: user.email,
        name: user.name,
        role: user.role,
      },
    });
  } catch (error) {
    console.error("Signin error:", error);
    res.status(500).json({ message: "Server error" });
  }
});

// Get current user
app.get('/api/me', authenticateToken, async (req, res) => {
  res.json({
    user: {
      id: req.user._id,
      email: req.user.email,
      name: req.user.name,
      role: req.user.role,
    },
  });
});

app.get('/api/user-all', authenticateToken, async (req, res) => {
  try {
    // Find the user by email from token
    const user = await usersCollection.findOne({ email: req.user.email });

    if (!user) {
      return res.status(404).json({ message: 'User not found' });
    }

    // Remove sensitive info if you want (optional)
    const { password, resetCode, resetCodeExpires, verificationCode, verificationCodeExpires, ...userData } = user;

    res.json({ user: userData });
  } catch (error) {
    console.error('Get user all data error:', error);
    res.status(500).json({ message: 'Server error' });
  }
}); 

// Sign out
app.post('/api/signout', authenticateToken, (req, res) => {
  res.json({ message: 'Signed out successfully' });
});

// Admin dashboard route
app.get('/api/admin/dashboard', authenticateToken, requireRole('Admin'), (req, res) => {
  res.json({
    message: 'Welcome to Admin Dashboard',
    data: ['User 1', 'User 2', 'User 3']
  });
});

// Debug endpoint to check user verification status
app.post('/api/debug-user', async (req, res) => {
  try {
    const { email } = req.body;
    
    if (!email) {
      return res.status(400).json({ error: 'Email is required' });
    }
    
    const user = await usersCollection.findOne({ email });
    
    if (!user) {
      return res.status(404).json({ error: 'User not found' });
    }
    
    res.json({
      email: user.email,
      isVerified: user.isVerified,
      hasVerificationCode: !!user.verificationCode,
      verificationCode: user.verificationCode,
      verificationCodeExpires: user.verificationCodeExpires,
      createdAt: user.createdAt
    });
  } catch (error) {
    console.error('Debug error:', error);
    res.status(500).json({ error: 'Server error' });
  }
});

// SuperAdmin dashboard route
app.get('/api/superadmin/dashboard', authenticateToken, requireRole('SuperAdmin'), (req, res) => {
  res.json({
    message: 'Welcome to SuperAdmin Dashboard',
    data: ['Admin 1', 'Admin 2', 'Admin 3']
  });
});

// user dashboard route
app.get('/api/user/dashboard', authenticateToken, requireRole('user'), (req, res) => {
  res.json({
    message: 'Welcome to user Dashboard',
    data: ['Task 1', 'Task 2', 'Task 3']
  });
});

// Start server with port handling
const startServer = (port) => {
  const server = app.listen(port, () => {
    console.log(`Server is running...on ${port}`);
  });

  server.on("error", (e) => {
    if (e.code === "EADDRINUSE") {
      console.log(`Port ${port} is in use, trying another port...`);
      startServer(port + 1);
    } else {
      console.error("Server error:", e);
    }
  });
};

// Start with default port
startServer(PORT);