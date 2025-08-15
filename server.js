// auth-backend/server.js
require('dotenv').config(); // Load environment variables from .env file
const express = require('express');
const mongoose = require('mongoose');
const bcrypt = require('bcryptjs');
const cors = require('cors');

const app = express();
const PORT = process.env.PORT || 5000;

// Middleware
// Enable CORS for all routes, allowing your frontend to make requests.
app.use(cors());
// Enable parsing of JSON request bodies, so you can receive data from the frontend.
app.use(express.json());

// MongoDB Connection
// Get the MongoDB connection URI from your environment variables (from the .env file).
const mongoURI = process.env.MONGO_URI;

// Connect to MongoDB using Mongoose.
mongoose.connect(mongoURI)
  .then(() => console.log('MongoDB connected successfully!')) // Success message
  .catch(err => console.error('MongoDB connection error:', err)); // Error handling

// User Schema (Define how user data will look in MongoDB)
// This defines the structure and validation rules for user documents in your database.
const userSchema = new mongoose.Schema({
  username: {
    type: String,
    required: true, // Username is mandatory
    unique: true,   // Each username must be unique
    trim: true      // Remove leading/trailing whitespace
  },
  email: {
    type: String,
    required: true,
    unique: true,
    trim: true,
    lowercase: true // Store emails in lowercase for consistency
  },
  password: {
    type: String,
    required: true // Password is mandatory
  },
  createdAt: {
    type: Date,
    default: Date.now // Automatically set creation date
  }
});

// Create a Mongoose Model from the schema. This model will be used to interact with the 'users' collection in MongoDB.
const User = mongoose.model('User', userSchema);

// --- API Routes ---

// Route for User Registration (Signup)
app.post('/api/signup', async (req, res) => {
  const { username, email, password } = req.body; // Extract data from request body

  try {
    // 1. Check if a user with the given email already exists in the database.
    let user = await User.findOne({ email });
    if (user) {
      // If user exists, send a 400 Bad Request response.
      return res.status(400).json({ message: 'User with this email already exists.' });
    }

    // 2. Hash the password for security.
    // Generate a salt (random string) to add to the password before hashing.
    const salt = await bcrypt.genSalt(10);
    // Hash the password using the generated salt.
    const hashedPassword = await bcrypt.hash(password, salt);

    // 3. Create a new User instance with the hashed password.
    user = new User({
      username,
      email,
      password: hashedPassword // Store the hashed password
    });

    // 4. Save the new user to the MongoDB database.
    await user.save();
    // Send a 201 Created response for successful registration.
    res.status(201).json({ message: 'User registered successfully!' });

  } catch (err) {
    // If any error occurs during the process, log it and send a 500 Server Error response.
    console.error(err.message);
    res.status(500).send('Server Error');
  }
});

// Route for User Login
app.post('/api/login', async (req, res) => {
  const { email, password } = req.body; // Extract email and password from request body

  try {
    // 1. Check if a user with the provided email exists.
    const user = await User.findOne({ email });
    if (!user) {
      // If no user is found, send a 400 Bad Request response with a generic error message.
      return res.status(400).json({ message: 'Invalid credentials.' });
    }

    // 2. Compare the provided password with the hashed password stored in the database.
    const isMatch = await bcrypt.compare(password, user.password);
    if (!isMatch) {
      // If passwords don't match, send a 400 Bad Request response.
      return res.status(400).json({ message: 'Invalid credentials.' });
    }

    // 3. If login is successful (user found and password matches), send a success message.
    // In a real application, you would generate and send a JSON Web Token (JWT) here
    // to keep the user logged in for subsequent requests. For this project, a simple
    // success message is sufficient for demonstration.
    res.json({ message: 'Login successful!', username: user.username, email: user.email });

  } catch (err) {
    // Handle any server errors during the login process.
    console.error(err.message);
    res.status(500).send('Server Error');
  }
});

// Start the server
// Listen for incoming requests on the specified port.
app.listen(PORT, () => console.log(`Server running on port ${PORT}`));