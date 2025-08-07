const express = require('express');
const User = require('../models/user');
const { 
  authenticate, 
  authorize, 
  authorizeMinRole, 
  authorizePermission,
  authorizeResourceOwner 
} = require('../middleware/auth');

const router = express.Router();

// All routes require authentication
router.use(authenticate);

// @route   GET /api/v1/users
// @desc    Get all users (Admin/Moderator only)
// @access  Private (Admin/Moderator)
router.get('/', authorizeMinRole(User.ROLES.MODERATOR), async (req, res) => {
  try {
    const {
      page = 1,
      limit = 10,
      role,
      isActive,
      search,
      sortBy = 'createdAt',
      sortOrder = 'desc'
    } = req.query;

    // Build filter object
    const filter = {};
    
    if (role) filter.role = role;
    if (isActive !== undefined) filter.isActive = isActive === 'true';
    if (search) {
      filter.$or = [
        { firstName: { $regex: search, $options: 'i' } },
        { lastName: { $regex: search, $options: 'i' } },
        { email: { $regex: search, $options: 'i' } }
      ];
    }

    // Calculate pagination
    const skip = (parseInt(page) - 1) * parseInt(limit);
    const sortDirection = sortOrder === 'desc' ? -1 : 1;

    // Get users with pagination
    const users = await User.find(filter)
      .select('-password -loginAttempts -lockUntil')
      .sort({ [sortBy]: sortDirection })
      .skip(skip)
      .limit(parseInt(limit));

    // Get total count for pagination
    const total = await User.countDocuments(filter);

    res.json({
      success: true,
      data: users,
      pagination: {
        currentPage: parseInt(page),
        totalPages: Math.ceil(total / parseInt(limit)),
        totalUsers: total,
        hasNextPage: skip + users.length < total,
        hasPrevPage: parseInt(page) > 1
      }
    });
  } catch (error) {
    console.error('Get users error:', error);
    res.status(500).json({
      success: false,
      message: 'Failed to fetch users'
    });
  }
});

// @route   GET /api/v1/users/:id
// @desc    Get user by ID
// @access  Private (Own profile or Admin)
router.get('/:id', async (req, res) => {
  try {
    const { id } = req.params;

    // Check if user can access this profile
    if (req.user._id.toString() !== id && !req.user.hasMinRole?.(User.ROLES.MODERATOR)) {
      // For non-admin users, get a fresh user object to check permissions
      const currentUser = await User.findById(req.user._id);
      if (!currentUser || !currentUser.hasMinRole(User.ROLES.MODERATOR)) {
        return res.status(403).json({
          success: false,
          message: 'Access denied. You can only view your own profile.'
        });
      }
    }

    const user = await User.findById(id).select('-password -loginAttempts -lockUntil');
    
    if (!user) {
      return res.status(404).json({
        success: false,
        message: 'User not found'
      });
    }

    res.json({
      success: true,
      data: user
    });
  } catch (error) {
    console.error('Get user error:', error);
    
    if (error.name === 'CastError') {
      return res.status(400).json({
        success: false,
        message: 'Invalid user ID format'
      });
    }

    res.status(500).json({
      success: false,
      message: 'Failed to fetch user'
    });
  }
});

// @route   PUT /api/v1/users/:id
// @desc    Update user profile (Own profile or Admin)
// @access  Private
router.put('/:id', async (req, res) => {
  try {
    const { id } = req.params;
    const {
      firstName,
      lastName,
      email,
      role,
      isActive,
      phone,
      dateOfBirth,
      bio,
      avatar
    } = req.body;

    // Check permissions
    const isOwnProfile = req.user._id.toString() === id;
    const currentUser = await User.findById(req.user._id);
    const canEditOthers = currentUser && currentUser.hasMinRole(User.ROLES.ADMIN);

    if (!isOwnProfile && !canEditOthers) {
      return res.status(403).json({
        success: false,
        message: 'Access denied. You can only edit your own profile.'
      });
    }

    // Find the user to update
    const userToUpdate = await User.findById(id);
    if (!userToUpdate) {
      return res.status(404).json({
        success: false,
        message: 'User not found'
      });
    }

    // Prepare update data
    const updateData = {};

    // Basic fields
    if (firstName !== undefined) updateData.firstName = firstName.trim();
    if (lastName !== undefined) updateData.lastName = lastName.trim();

    // Email update (admin only or own profile)
    if (email !== undefined) {
      if (!isOwnProfile && !canEditOthers) {
        return res.status(403).json({
          success: false,
          message: 'Only admins can change other users\' email addresses'
        });
      }
      updateData.email = email.toLowerCase().trim();
    }

    // Role and status updates (admin only)
    if (role !== undefined || isActive !== undefined) {
      if (!canEditOthers) {
        return res.status(403).json({
          success: false,
          message: 'Only admins can change user roles and status'
        });
      }

      // Prevent self-demotion for super admins
      if (isOwnProfile && req.user.role === User.ROLES.SUPER_ADMIN) {
        if (role && role !== User.ROLES.SUPER_ADMIN) {
          return res.status(400).json({
            success: false,
            message: 'Super admins cannot demote themselves'
          });
        }
        if (isActive === false) {
          return res.status(400).json({
            success: false,
            message: 'Super admins cannot deactivate themselves'
          });
        }
      }

      if (role !== undefined) updateData.role = role;
      if (isActive !== undefined) updateData.isActive = isActive;
    }

    // Profile fields
    if (phone !== undefined) updateData['profile.phone'] = phone;
    if (dateOfBirth !== undefined) updateData['profile.dateOfBirth'] = dateOfBirth;
    if (bio !== undefined) updateData['profile.bio'] = bio;
    if (avatar !== undefined) updateData['profile.avatar'] = avatar;

    // Update user
    const updatedUser = await User.findByIdAndUpdate(
      id,
      updateData,
      { new: true, runValidators: true }
    ).select('-password -loginAttempts -lockUntil');

    res.json({
      success: true,
      message: 'User updated successfully',
      data: updatedUser
    });
  } catch (error) {
    console.error('Update user error:', error);
    
    if (error.name === 'ValidationError') {
      const messages = Object.values(error.errors).map(err => err.message);
      return res.status(400).json({
        success: false,
        message: messages.join(', ')
      });
    }

    if (error.code === 11000) {
      return res.status(400).json({
        success: false,
        message: 'Email address is already in use'
      });
    }

    res.status(500).json({
      success: false,
      message: 'Failed to update user'
    });
  }
});

// @route   DELETE /api/v1/users/:id
// @desc    Delete user (Admin only)
// @access  Private (Admin)
router.delete('/:id', authorizeMinRole(User.ROLES.ADMIN), async (req, res) => {
  try {
    const { id } = req.params;

    // Prevent self-deletion
    if (req.user._id.toString() === id) {
      return res.status(400).json({
        success: false,
        message: 'You cannot delete your own account'
      });
    }

    const user = await User.findById(id);
    
    if (!user) {
      return res.status(404).json({
        success: false,
        message: 'User not found'
      });
    }

    // Prevent deletion of super admins by regular admins
    if (user.role === User.ROLES.SUPER_ADMIN && req.user.role !== User.ROLES.SUPER_ADMIN) {
      return res.status(403).json({
        success: false,
        message: 'Only super admins can delete other super admins'
      });
    }

    await User.findByIdAndDelete(id);

    res.json({
      success: true,
      message: 'User deleted successfully'
    });
  } catch (error) {
    console.error('Delete user error:', error);
    res.status(500).json({
      success: false,
      message: 'Failed to delete user'
    });
  }
});

// @route   PUT /api/v1/users/:id/deactivate
// @desc    Deactivate user account (Admin only)
// @access  Private (Admin)
router.put('/:id/deactivate', authorizeMinRole(User.ROLES.ADMIN), async (req, res) => {
  try {
    const { id } = req.params;

    // Prevent self-deactivation
    if (req.user._id.toString() === id) {
      return res.status(400).json({
        success: false,
        message: 'You cannot deactivate your own account'
      });
    }

    const user = await User.findByIdAndUpdate(
      id,
      { isActive: false },
      { new: true }
    ).select('-password -loginAttempts -lockUntil');

    if (!user) {
      return res.status(404).json({
        success: false,
        message: 'User not found'
      });
    }

    res.json({
      success: true,
      message: 'User deactivated successfully',
      data: user
    });
  } catch (error) {
    console.error('Deactivate user error:', error);
    res.status(500).json({
      success: false,
      message: 'Failed to deactivate user'
    });
  }
});

// @route   PUT /api/v1/users/:id/activate
// @desc    Activate user account (Admin only)
// @access  Private (Admin)
router.put('/:id/activate', authorizeMinRole(User.ROLES.ADMIN), async (req, res) => {
  try {
    const { id } = req.params;

    const user = await User.findByIdAndUpdate(
      id,
      { 
        isActive: true,
        $unset: { lockUntil: 1, loginAttempts: 1 } // Reset any locks
      },
      { new: true }
    ).select('-password -loginAttempts -lockUntil');

    if (!user) {
      return res.status(404).json({
        success: false,
        message: 'User not found'
      });
    }

    res.json({
      success: true,
      message: 'User activated successfully',
      data: user
    });
  } catch (error) {
    console.error('Activate user error:', error);
    res.status(500).json({
      success: false,
      message: 'Failed to activate user'
    });
  }
});

// @route   GET /api/v1/users/stats/overview
// @desc    Get user statistics (Admin/Moderator only)
// @access  Private (Admin/Moderator)
router.get('/stats/overview', authorizeMinRole(User.ROLES.MODERATOR), async (req, res) => {
  try {
    const totalUsers = await User.countDocuments();
    const activeUsers = await User.countDocuments({ isActive: true });
    const inactiveUsers = await User.countDocuments({ isActive: false });
    const usersByRole = await User.aggregate([
      {
        $group: {
          _id: '$role',
          count: { $sum: 1 }
        }
      }
    ]);

    // Recent registrations (last 30 days)
    const thirtyDaysAgo = new Date();
    thirtyDaysAgo.setDate(thirtyDaysAgo.getDate() - 30);
    const recentRegistrations = await User.countDocuments({
      createdAt: { $gte: thirtyDaysAgo }
    });

    res.json({
      success: true,
      data: {
        totalUsers,
        activeUsers,
        inactiveUsers,
        recentRegistrations,
        usersByRole: usersByRole.reduce((acc, item) => {
          acc[item._id] = item.count;
          return acc;
        }, {})
      }
    });
  } catch (error) {
    console.error('Get user stats error:', error);
    res.status(500).json({
      success: false,
      message: 'Failed to fetch user statistics'
    });
  }
});

module.exports = router;