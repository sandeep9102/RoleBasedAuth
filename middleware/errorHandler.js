// Global error handling middleware
const errorHandler = (err, req, res, next) => {
    let error = { ...err };
    error.message = err.message;
  
    console.error('Error:', err);
  
    // Mongoose bad ObjectId
    if (err.name === 'CastError') {
      const message = 'Invalid resource ID format';
      error = { message, statusCode: 400 };
    }
  
    // Mongoose duplicate key
    if (err.code === 11000) {
      let message = 'Duplicate field value entered';
      
      // Extract field name from error
      const field = Object.keys(err.keyValue)[0];
      if (field === 'email') {
        message = 'Email address is already registered';
      }
      
      error = { message, statusCode: 400 };
    }
  
    // Mongoose validation error
    if (err.name === 'ValidationError') {
      const message = Object.values(err.errors).map(val => val.message).join(', ');
      error = { message, statusCode: 400 };
    }
  
    // JWT errors
    if (err.name === 'JsonWebTokenError') {
      const message = 'Invalid token';
      error = { message, statusCode: 401 };
    }
  
    if (err.name === 'TokenExpiredError') {
      const message = 'Token expired';
      error = { message, statusCode: 401 };
    }
  
    // Rate limiting errors
    if (err.statusCode === 429) {
      error = { 
        message: 'Too many requests, please try again later',
        statusCode: 429 
      };
    }
  
    res.status(error.statusCode || 500).json({
      success: false,
      message: error.message || 'Internal Server Error',
      ...(process.env.NODE_ENV === 'development' && { stack: err.stack })
    });
  };
  
  // Handle unhandled promise rejections
  process.on('unhandledRejection', (err, promise) => {
    console.error('Unhandled Promise Rejection:', err);
    // Close server & exit process
    process.exit(1);
  });
  
  // Handle uncaught exceptions
  process.on('uncaughtException', (err) => {
    console.error('Uncaught Exception:', err);
    process.exit(1);
  });
  
  module.exports = { errorHandler };