import mongoose from 'mongoose';


function connnectDB() {
   try {
      mongoose.connect(process.env.MONGODB_URI);
      console.log('MongoDB connected successfully');
   }
   catch (error) {
      console.error('Error connecting to MongoDB:', error);
      process.exit(1);
   }
}

export default connnectDB;