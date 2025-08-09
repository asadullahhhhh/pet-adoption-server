# Pet Adoption Platform - Server Side

Backend API for the Pet Adoption Platform built using **Node.js**, **Express.js**, and **MongoDB**.

## Features
- RESTful API for managing pets, users, and adoption requests
- User authentication and authorization using JWT
- Role-based access control (admin and user)
- CRUD operations for pets and adoption requests
- Data validation and error handling
- Pagination and filtering support
- Secure environment variable management with `.env`

## Technologies Used
- Node.js
- Express.js
- MongoDB 
- JSON Web Tokens 
- dotenv for environment variables

## Getting Started

### Prerequisites
- Node.js installed
- MongoDB instance 
- `.env` file with necessary environment variables (see below)

### Installation
1. Clone the repository  
   ```bash
   git clone <your-server-repo-url>

### Install dependencies

   - cd server
   - npm install

### Create a .env file with variables like:

  - PORT=5000
  - MONGODB_URI=your_mongodb_connection_string
  - JWT_SECRET=your_jwt_secret_key

### Start the server

  - npm run dev
