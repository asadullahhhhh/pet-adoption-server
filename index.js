require("dotenv").config();
const express = require("express");
const cookieParser = require("cookie-parser");
const app = express();
const cors = require("cors");
const jwt = require("jsonwebtoken");
const { MongoClient, ServerApiVersion, ObjectId } = require("mongodb");
const stripe = require("stripe")(process.env.PAYMENT_KEY);
const port = process.env.PORT || 5000;

// middleware
app.use(
  cors({
    origin: [process.env.CLIENT_ORIGIN],
    credentials: true,
  })
);
app.use(express.json());
app.use(cookieParser());





// mongodb uri
const uri = `mongodb+srv://${process.env.MONGO_USER}:${process.env.MONGO_PASS}@cluster0.cacq6yf.mongodb.net/?retryWrites=true&w=majority&appName=Cluster0`;

// mongo client
const client = new MongoClient(uri, {
  serverApi: {
    version: ServerApiVersion.v1,
    strict: true,
    deprecationErrors: true,
  },
});

async function run() {
  const adoptionDB = client.db("adoptionDB");
  const userCollection = adoptionDB.collection("users");
  const petsCollection = adoptionDB.collection("adoptPet");
  const adoptionRequist = adoptionDB.collection("adoptionRequest");
  const donationCamp = adoptionDB.collection("donation-campaing");

  // Custom middleware
  const verifyJWT = (req, res, next) => {
    const token = req.cookies.token;
    if (!token) return res.status(401).send({ message: "Unauthorized" });

    jwt.verify(token, process.env.JWT_SECRET, (err, decoded) => {
      if (err) return res.status(403).send({ message: "Forbidden" });
      req.user = decoded;
      next();
    });
  };

  const verifyAdmin = async (req, res, next) => {
    try {
      const email = req?.user?.email;
      if (!email) {
        return res
          .status(401)
          .json({ message: "Unauthorized: No email in token" });
      }

      // ✅ Find user in DB
      const user = await userCollection.findOne({ email });

      if (!user) {
        return res.status(404).json({ message: "User not found" });
      }

      if (user.role !== "admin") {
        return res.status(403).json({ message: "Forbidden: Admins only" });
      }

      // ✅ Attach user data to req for later use
      req.dbUser = user;
      next();
    } catch (error) {
      console.error("verifyAdmin error:", error);
      res.status(500).json({ message: "Internal server error" });
    }
  };

  const verifyUserEmail = (req, res, next) => {
    const tokenEmail = req?.user?.email;
    const requestEmail =
      req?.query?.email || req?.params?.email || req?.body?.email;

    // console.log(tokenEmail,'tt',  requestEmail, 'gg');

    // Allow admin to skip this check
    if (req.user?.role === "admin") return next();

    if (!tokenEmail || !requestEmail || tokenEmail !== requestEmail) {
      return res.status(403).send({ error: "Forbidden: Email mismatch" });
    }

    next();
  };

  try {
    // ========================================== get user role ==========================================
    // GET /user-role?email=someone@mail.com
    app.get("/user-role", async (req, res) => {
      const { email } = req.query;

      if (!email) {
        return res.status(400).json({ error: "Email is required" });
      }

      try {
        const user = await userCollection.findOne({ email });

        if (!user) {
          return res.status(404).send({ error: "User not found" });
        }

        res.send({ role: user.role });
      } catch (error) {
        console.error("Error fetching user role:", error);
        res.status(500).send({ error: "Internal Server Error" });
      }
    });

    // =========================================== JWt api ==================================================
    app.post("/jwt", async (req, res) => {
      const { email } = req?.body;

      // Step 1: Validate credentials from DB
      const user = await userCollection.findOne({ email });
      if (!user) {
        return res.status(401).send({ message: "Invalid credentials" });
      }

      // Step 2: Create JWT token
      const token = jwt.sign(
        { email: user.email, role: user.role },
        process.env.JWT_SECRET,
        {
          expiresIn: "3d",
        }
      );

      // Step 3: Send token as secure cookie
      res.cookie("token", token, {
        httpOnly: true,
        secure: false,
        maxAge: 7 * 24 * 60 * 60 * 1000, // 7 days
      });

      res.send({ message: "Login successful" });
    });

    app.post("/jwt/logout", (req, res) => {
      res.clearCookie("token", {
        httpOnly: true,
        secure: false,
      });
      res.send({ message: "Logout successful" });
    });

    // ========================================== Home page api =============================================

    // GET /api/pets/featured
    app.get("/featured", async (req, res) => {
      try {
        const featuredPets = await petsCollection
          .find({ isFeatured: true })
          .limit(8)
          .toArray();

        res.send(featuredPets);
      } catch (error) {
        console.error("Error fetching featured pets:", error);
        res.status(500).send({ message: "Server error" });
      }
    });

    // ======================================================================================================

    // =========================================== admin route api ==========================================

    // ------------------------ users api

    // GET /users?search=email
    app.get(
      "/users",
      verifyJWT,
      verifyUserEmail,
      verifyAdmin,
      async (req, res) => {
        try {
          const searchEmail = req?.query?.search;
          const excludeEmail = req?.query?.excludeEmail;

          // Base query for searching email with regex
          let query = searchEmail
            ? { email: { $regex: searchEmail, $options: "i" } }
            : {};

          // If excludeEmail is provided, exclude that email from the results
          if (excludeEmail) {
            query = {
              ...query,
              email: {
                ...query.email, // keep regex if exists
                $ne: excludeEmail, // exclude this email
              },
            };
          }

          const users = await userCollection.find(query).toArray();
          res.status(200).send(users);
        } catch (error) {
          console.error("Error getting users:", error);
          res.status(500).send({ message: "Internal server error" });
        }
      }
    );

    // PATCH /users/role
    app.patch("/users/role", async (req, res) => {
      const { email, currentRole } = req.body;

      if (!email || !currentRole) {
        return res
          .status(400)
          .send({ message: "Email and currentRole are required" });
      }

      const newRole = currentRole === "admin" ? "user" : "admin";

      try {
        const result = await userCollection.updateOne(
          { email },
          { $set: { role: newRole } }
        );

        if (result.modifiedCount === 0) {
          return res
            .status(404)
            .send({ message: "User not found or already same role" });
        }

        res.status(200).send({
          message: `User role changed to ${newRole} successfully`,
          newRole,
          result,
        });
      } catch (error) {
        console.error("Role update failed:", error);
        res.status(500).send({ message: "Internal server error" });
      }
    });

    // -------------------------------------all pet api

    // 1️⃣ Get All Pets (search, filter, pagination)
    app.get("/petss", verifyJWT, verifyUserEmail, verifyAdmin, async (req, res) => {
      try {
        const { search = "", filter = "all", page = 1, limit = 10 } = req.query;
        const skip = (parseInt(page) - 1) * parseInt(limit);

        const query = {};

        if (search) {
          query.name = { $regex: search, $options: "i" }; // case-insensitive name search
        }

        if (filter === "adopted") {
          query.status = "adopted";
        } else if (filter === "notadopted") {
          query.status = { $in: ["pending", "rejected"] };
        }

        const total = await petsCollection.countDocuments(query);
        const pets = await petsCollection
          .find(query)
          .sort({ createdAt: -1 })
          .skip(skip)
          .limit(parseInt(limit))
          .toArray();

        res.json({ total, pets });
      } catch (err) {
        res.status(500).json({ error: "Failed to fetch pets" });
      }
    });

    // 2️⃣ Delete Pet by ID
    app.delete("/pets/:id", async (req, res) => {
      try {
        const id = req.params.id;
        const result = await petsCollection.deleteOne({
          _id: new ObjectId(id),
        });

        if (result.deletedCount === 1) {
          res.json({ message: "Pet deleted successfully", result });
        } else {
          res.status(404).json({ error: "Pet not found" });
        }
      } catch (err) {
        res.status(500).json({ error: "Failed to delete pet" });
      }
    });

    // 3️⃣ Toggle Adopt / Unadopt
    app.patch("/pets/:id/adopt", async (req, res) => {
      try {
        const id = req.params.id;
        const { status } = req.body;

        const update = {
          status,
          adopted: status === "adopted",
          adoptedAt: status === "adopted" ? new Date().toLocaleString() : null,
        };

        const result = await petsCollection.updateOne(
          { _id: new ObjectId(id) },
          { $set: update }
        );

        if (result.modifiedCount === 1) {
          res.send({ message: "Pet status updated successfully", result });
        } else {
          res.status(404).send({ error: "Pet not found or not updated" });
        }
      } catch (err) {
        res.status(500).send({ error: "Failed to update status" });
      }
    });

    // ---------------------------------   --------------- admin home page api ----------------   -----------------------------------

    // Overview Counts Endpoint
    app.get("/dashboard/overviews", async (req, res) => {
      try {
        const db = req.app.locals.db;
        const [
          totalUsers,
          totalPets,
          totalAdoptionRequests,
          totalDonationCampaigns,
        ] = await Promise.all([
          userCollection.countDocuments(),
          petsCollection.countDocuments(),
          adoptionRequist.countDocuments(),
          donationCamp.countDocuments(),
        ]);

        res.send({
          totalUsers,
          totalPets,
          totalAdoptionRequests,
          totalDonationCampaigns,
        });
      } catch (err) {
        res.status(500).json({ error: "Overview fetch failed" });
      }
    });

    // Pie Chart Data: Adoption
    app.get("/dashboard/adoption-stats", async (req, res) => {
      try {
        const totalRequests = await adoptionRequist.countDocuments();
        const adoptedCount = await petsCollection.countDocuments({
          status: "adopted",
        });
        res.send({
          totalRequests,
          adoptedCount,
          pendingCount: totalRequests - adoptedCount,
        });
      } catch (err) {
        res.status(500).send({ error: "Adoption stats fetch failed" });
      }
    });

    // Donation Funds Pie Data
    app.get("/dashboard/donation-stats", async (req, res) => {
      try {
        const db = req.app.locals.db;
        const camps = await donationCamp.find().toArray();
        const totalGoal = camps.reduce(
          (sum, c) => sum + Number(c.maxDonationAmount),
          0
        );
        const totalRaised = camps.reduce(
          (sum, c) => sum + Number(c.totalDonatedAmount),
          0
        );
        res.send({
          totalGoal,
          totalRaised,
          remaining: totalGoal - totalRaised,
        });
      } catch (err) {
        res.status(500).send({ error: "Donation stats fetch failed" });
      }
    });

    // GET /dashboard/new-users-last3days
    app.get("/new-users-last3days", async (req, res) => {
      try {
        const result = await userCollection
          .aggregate([
            {
              $project: {
                dateOnly: { $substrBytes: ["$created_At", 0, 10] }, // Extract "YYYY-MM-DD"
              },
            },
            {
              $group: {
                _id: "$dateOnly",
                count: { $sum: 1 },
              },
            },
            {
              $sort: { _id: 1 }, // ascending by date
            },
            {
              $limit: 3, // Last 3 days (optional)
            },
          ])
          .toArray();

        res.send(result);
      } catch (err) {
        console.error("Error fetching user stats:", err);
        res.status(500).send({ error: "Internal server error" });
      }
    });

    //  Recent Activity (Last 5 items each)
    app.get("/dashboard/recent-activity", async (req, res) => {
      try {
        const [latestUsers, latestAdoptions, latestDonations] =
          await Promise.all([
            userCollection.find().sort({ created_At: -1 }).limit(5).toArray(),
            adoptionRequist.find().sort({ adoptedAt: -1 }).limit(5).toArray(),

            donationCamp.find().sort({ createdAt: -1 }).limit(5).toArray(),
          ]);
        res.send({ latestUsers, latestAdoptions, latestDonations });
      } catch (err) {
        res.status(500).send({ error: "Recent activity fetch failed" });
      }
    });

    // -------------------------------------------- Donation api

    app.get("/donations", verifyJWT, verifyUserEmail, verifyAdmin, async (req, res) => {
      try {
        const page = parseInt(req.query.page) || 1;
        const limit = parseInt(req.query.limit) || 10;
        const skip = (page - 1) * limit;

        const total = await donationCamp.countDocuments();
        const donations = await donationCamp
          .find()
          .sort({ createdAt: -1 }) // latest first
          .skip(skip)
          .limit(limit)
          .toArray();

        res.status(200).send({ total, page, limit, donations });
      } catch (error) {
        res.status(500).send({ error: "Failed to fetch donation campaigns" });
      }
    });

    app.delete("/donations/:id", async (req, res) => {
      try {
        const id = req.params.id;

        const result = await donationCamp.deleteOne({
          _id: new ObjectId(id),
        });

        if (result.deletedCount === 1) {
          res
            .status(200)
            .send({ message: "Donation campaign deleted successfully" });
        } else {
          res.status(404).send({ error: "Donation campaign not found" });
        }
      } catch (error) {
        res.status(500).send({ error: "Failed to delete donation campaign" });
      }
    });

    // ======================================================================================================

    // Store user InFo
    app.post("/users", async (req, res) => {
      const userInfo = req.body;
      userInfo.role = "user";
      userInfo.created_At = new Date().toISOString();
      userInfo.last_loggedIn = new Date().toISOString();

      const query = {
        email: userInfo?.email,
      };

      const alreadyExist = await userCollection.findOne(query);

      if (alreadyExist) {
        const result = await userCollection.updateOne(query, {
          $set: {
            last_loggedIn: new Date().toISOString(),
          },
        });

        return res.send(result);
      }

      const result2 = await userCollection.insertOne(userInfo);
      res.send(result2);
    });

    // GET /pets
    app.get("/pets", async (req, res) => {
      try {
        const { category, name, page = 1, limit = 9 } = req.query;
        const pageNum = parseInt(page);
        const limitNum = parseInt(limit);

        let query = {};
        if (category) query.category = category;
        if (name) query.name = { $regex: name, $options: "i" };

        const totalCount = await petsCollection.countDocuments(query);
        const totalPages = Math.ceil(totalCount / limitNum);

        const pets = await petsCollection
          .find(query)
          .sort({ createdAt: -1 })
          .skip((pageNum - 1) * limitNum)
          .limit(limitNum)
          .toArray();

        const hasMore = pageNum < totalPages;

        res.send({
          pets,
          hasMore,
          page: pageNum,
          totalPages,
          totalCount,
        });
      } catch (error) {
        console.error(error);
        res.status(500).send({ error: "Server Error" });
      }
    });

    // post pet data
    app.post("/pets", async (req, res) => {
      try {
        const petData = req.body;
        petData.createdAt = new Date().toISOString();
        const result = await petsCollection.insertOne(petData);
        res.status(201).send({
          message: "Pet added successfully",
          insertedId: result.insertedId,
        });
      } catch (err) {
        console.error("Error adding pet:", err);
        res
          .status(500)
          .send({ message: "Failed to add pet", error: err.message });
      }
    });

    // Get pet by id
    app.get("/pets/:id", async (req, res) => {
      try {
        const id = req.params.id;
        const pet = await petsCollection.findOne({ _id: new ObjectId(id) });
        if (!pet) return res.status(404).json({ error: "Pet not found" });
        res.send(pet);
      } catch (error) {
        console.error(error);
        res.status(500).send({ error: "Server Error" });
      }
    });

    app.post("/adoptPet", async (req, res) => {
      const requestData = {
        ...req.body,
        status: "pending",
        adoptedAt: null,
        createdAt: new Date().toISOString(),
      };
      const result = await adoptionRequist.insertOne(requestData);
      res.send(result);
    });

    // ========================================== Dashboard Home api =========================================

    // dashboard overview
    app.get(
      "/dashboard/overview",
      verifyJWT,
      verifyUserEmail,
      async (req, res) => {
        const email = req.query.email;
        try {
          const totalPetsAdded = await petsCollection.countDocuments({
            "addedBy.email": email,
          });
          const totalPetsAdopted = await petsCollection.countDocuments({
            "addedBy.email": email,
            adopted: true,
          });

          const totalCampaigns = await donationCamp.countDocuments({
            userEmail: email,
          });

          const donationDocs = await donationCamp
            .find({ "donators.donorEmail": email })
            .toArray();

          const totalDonatedAmount = donationDocs.reduce((acc, doc) => {
            const matched =
              doc.donators?.filter((d) => d.donorEmail === email) || [];
            const total = matched.reduce((sum, d) => sum + d.amount, 0);
            return acc + total;
          }, 0);

          res.send({
            totalPetsAdded,
            totalPetsAdopted,
            totalCampaigns,
            totalDonatedAmount,
          });
        } catch (error) {
          console.error("Dashboard overview error:", error);
          res.status(500).send({ error: "Failed to load dashboard overview." });
        }
      }
    );

    // recent pets api
    app.get(
      "/dashboard/recent-pets",
      verifyJWT,
      verifyUserEmail,
      async (req, res) => {
        const email = req.query.email;
        try {
          const pets = await petsCollection
            .find({ "addedBy.email": email })
            .sort({ createdAt: -1 })
            .limit(5)
            .project({ name: 1, adopted: 1, createdAt: 1 })
            .toArray();

          res.send(pets);
        } catch (error) {
          console.error("Recent pets error:", error);
          res.status(500).send({ error: "Failed to fetch recent pets." });
        }
      }
    );

    // recent donation api
    app.get(
      "/dashboard/recent-donations",
      verifyJWT,
      verifyUserEmail,
      async (req, res) => {
        const userEmail = req.query.email;
        try {
          const donations = await donationCamp
            .find({ "donators.donorEmail": userEmail })
            .project({ petImage: 1, longDescription: 1, donators: 1 })
            .toArray();

          const userDonations = [];

          for (const campaign of donations) {
            const filtered =
              campaign.donators?.filter((d) => d.donorEmail === userEmail) ||
              [];
            for (const d of filtered) {
              userDonations.push({
                petImage: campaign.petImage,
                description: campaign.longDescription,
                amount: d.amount,
              });
            }
          }

          const recent = userDonations
            .sort((a, b) => b.amount - a.amount)
            .slice(0, 3);
          res.send(recent);
        } catch (error) {
          console.error("Recent donations error:", error);
          res.status(500).send({ error: "Failed to fetch recent donations." });
        }
      }
    );

    // ========================================================                   ===============================================

    // Is Already requested api
    app.get("/adoptPet/requested", async (req, res) => {
      const { email, petId } = req.query;
      if (!email || !petId) {
        return res.status(400).send({ message: "Missing userId or petId" });
      }
      const query = { userEmail: email, petId };
      const exists = await adoptionRequist.findOne(query);
      res.send({ requested: !!exists });
    });

    // ------------------------------------------------------  Dashboard pets api --------------------------------------------------
    // My Added Pets
    app.get("/my-added-pets", verifyJWT, verifyUserEmail, async (req, res) => {
      try {
        const email = req.query.email;
        const page = parseInt(req.query.page) || 1;
        const limit = parseInt(req.query.limit) || 10;
        const skip = (page - 1) * limit;

        const query = { "addedBy.email": email };

        const pets = await petsCollection
          .find(query)
          .skip(skip)
          .limit(limit)
          .toArray();
        const totalCount = await petsCollection.countDocuments(query);

        res.status(200).send({
          pets,
          currentPage: page,
          totalPages: Math.ceil(totalCount / limit),
          totalCount,
        });
      } catch (error) {
        res.status(500).send({ message: "Failed to fetch pets", error });
      }
    });

    // Update adopted status
    app.patch("/pet-adopted/:id", async (req, res) => {
      try {
        const { id } = req.params;
        const result = await petsCollection.updateOne(
          { _id: new ObjectId(id) },
          { $set: { adopted: true, adoptedAt: new Date() } }
        );

        if (result.modifiedCount === 1) {
          res.json({ message: "Pet marked as adopted" });
        } else {
          res.status(404).send({ message: "Pet not found" });
        }
      } catch (error) {
        res.status(500).send({ message: "Failed to update status", error });
      }
    });

    // Delete pet
    app.delete("/pet/:id", async (req, res) => {
      try {
        const { id } = req.params;
        const result = await petsCollection.deleteOne({
          _id: new ObjectId(id),
        });

        if (result.deletedCount === 1) {
          res.json({ message: "Pet deleted successfully" });
        } else {
          res.status(404).send({ message: "Pet not found" });
        }
      } catch (error) {
        res.status(500).send({ message: "Failed to delete pet", error });
      }
    });

    // Update pet info by ID
    app.patch("/pets/:id", async (req, res) => {
      try {
        const { id } = req.params;
        const updateData = req.body;

        const result = await petsCollection.updateOne(
          { _id: new ObjectId(id) },
          { $set: updateData }
        );

        if (result.modifiedCount === 1) {
          res.send({ message: "Pet updated successfully" });
        } else {
          res.status(404).send({ message: "Pet not found or nothing changed" });
        }
      } catch (error) {
        res.status(500).send({ message: "Failed to update pet", error });
      }
    });

    // 2. Get received requests (for pets the user added)
    app.get(
      "/adoption-requests/received/:email",
      verifyJWT,
      verifyUserEmail,
      async (req, res) => {
        try {
          const email = req.params.email;

          const requests = await adoptionRequist
            .find({ ownerEmail: email })
            // .sort({ adoptedAt: -1 }) // or remove temporarily
            .toArray();

          res.send(requests);
        } catch (error) {
          console.error("Adoption Requests Fetch Error:", error);
          res
            .status(500)
            .send({ message: "Internal Server Error", error: error.message });
        }
      }
    );

    // GET Sent Requests by user email
    app.get(
      "/adoption-requests/sent/:email",
      verifyJWT,
      verifyUserEmail,
      async (req, res) => {
        const { email } = req.params;

        try {
          const adoptionRequests = await adoptionRequist
            .find({ userEmail: email }) // user who sent the requests
            .sort({ createdAt: -1 })
            .toArray();

          res.send(adoptionRequests);
        } catch (err) {
          console.error("Failed to get sent adoption requests:", err);
          res
            .status(500)
            .send({ message: "Failed to fetch sent adoption requests" });
        }
      }
    );

    // DELETE /adoption-requests
    app.delete("/delete/request", async (req, res) => {
      const { userEmail, petId } = req.body;

      try {
        const result = await adoptionRequist.deleteOne({
          userEmail,
          petId,
        });

        if (result.deletedCount === 0) {
          return res.status(404).json({ message: "Request not found" });
        }

        res.send({ message: "Request cancelled successfully" });
      } catch (err) {
        console.error("Cancel request error:", err);
        res.status(500).send({ message: "Failed to cancel request" });
      }
    });

    // 4. Update request status (accept/reject)
    app.patch("/adoption-requests/:id", async (req, res) => {
      const id = req.params.id;
      const { status } = req.body;

      const requestUpdate = await adoptionRequist.updateOne(
        { _id: new ObjectId(id) },
        { $set: { status, adoptedAt: new Date().toISOString() } }
      );

      // If accepted, update pet status too
      if (status === "accepted") {
        const request = await adoptionRequist.findOne({
          _id: new ObjectId(id),
        });
        if (request?.petId) {
          await petsCollection.updateOne(
            { _id: new ObjectId(request.petId) },
            {
              $set: {
                adopted: true,
                status: "adopted",
                adoptedAt: new Date().toISOString(),
              },
            }
          );
        }
      }

      res.send(requestUpdate);
    });

    // 5. Cancel/Delete a request
    app.delete("/adoption-requests/:id", async (req, res) => {
      const id = req.params.id;
      const result = await adoptionRequest.deleteOne({ _id: new ObjectId(id) });
      res.send(result);
    });

    app.get("/", (req, res) => {
      res.send("Pet Adoption API running 🚀");
    });

    // ======================================= Donation Public page api ========================================
    // GET /donation-campaigns?page=1&limit=9
    app.get("/donation-campaigns", async (req, res) => {
      try {
        const page = parseInt(req.query.page) || 1;
        const limit = parseInt(req.query.limit) || 9;

        const skip = (page - 1) * limit;

        const total = await donationCamp.countDocuments();

        const campaigns = await donationCamp
          .find()
          .sort({ createdAt: -1 }) // important for descending date
          .skip(skip)
          .limit(limit)
          .toArray();

        const totalPages = Math.ceil(total / limit);

        res.send({
          campaigns,
          hasMore: page < totalPages,
        });
      } catch (error) {
        console.error(error);
        res.status(500).send({ error: "Server error" });
      }
    });

    // GET /donation-campaigns/recommended?excludeId=123
    app.get("/donation-campaigns/recommended", async (req, res) => {
      const excludeId = req.query.excludeId;
      // console.log(excludeId);
      const campaigns = await donationCamp
        .find({
          _id: { $ne: new ObjectId(excludeId) },
          status: "active",
          lastDate: { $gte: new Date().toISOString() },
        })
        .sort({ createdAt: -1 })
        .limit(3)
        .toArray();

      console.log(campaigns);
      res.send(campaigns);
    });

    // ======================================== My donations page api ===========================================

    // GET /donation-campaigns/donated/:userEmail
    app.get(
      "/donation-campaigns/donated/:email",
      verifyJWT,
      verifyUserEmail,
      async (req, res) => {
        const userEmail = req.params.email;
        try {
          const campaigns = await donationCamp
            .find({ "donators.donorEmail": userEmail })
            .toArray();
          res.send(campaigns);
        } catch (error) {
          res.status(500).send({ message: "Failed to fetch campaigns", error });
        }
      }
    );

    // PATCH /donation-campaigns/refund/:campaignId
    app.patch("/donation-campaigns/refund/:campaignId", async (req, res) => {
      const { campaignId } = req.params;
      const { donorEmail } = req.body;

      if (!donorEmail)
        return res.status(400).json({ message: "Donor email required" });

      try {
        // Pull donor from donators array
        const updateResult = await donationCamp.updateOne(
          { _id: new ObjectId(campaignId) },
          { $pull: { donators: { donorEmail } } }
        );

        if (updateResult.modifiedCount === 0) {
          return res
            .status(404)
            .json({ message: "Donation not found or already refunded" });
        }

        res.send({ message: "Refund requested successfully" });
      } catch (error) {
        res.status(500).send({ message: "Refund request failed", error });
      }
    });

    // ======================================== Donation api ====================================================
    // Create a campaign
    app.post("/donation-campain", async (req, res) => {
      try {
        const {
          petImage,
          maxDonationAmount,
          lastDate,
          shortDescription,
          longDescription,
          email,
        } = req.body;

        const newCampaign = {
          userEmail: email,
          petImage,
          maxDonationAmount: Number(maxDonationAmount),
          lastDate,
          shortDescription,
          longDescription,
          createdAt: new Date().toISOString(),
          totalDonatedAmount: 0,
          status: "active",
          donators: [],
        };

        const result = await donationCamp.insertOne(newCampaign);
        res.status(201).send({ success: true, id: result.insertedId });
      } catch (error) {
        res.status(500).send({ success: false, message: error.message });
      }
    });

    // get donation campains
    app.get(
      "/my-donation-campaigns",
      verifyJWT,
      verifyUserEmail,
      async (req, res) => {
        const { email, page = 1, limit = 10 } = req.query;
        if (!email) return res.status(400).json({ error: "Email is required" });

        const skip = (parseInt(page) - 1) * parseInt(limit);

        try {
          const campaigns = await donationCamp
            .find({ userEmail: email })
            .sort({ createdAt: -1 })
            .skip(skip)
            .limit(parseInt(limit))
            .toArray();

          const total = await donationCamp.countDocuments({ userEmail: email });

          res.send({ campaigns, total });
        } catch (error) {
          res.status(500).send({ error });
        }
      }
    );

    // Pause Donation campain api
    app.patch("/donation-campaigns/:id/status", async (req, res) => {
      const { id } = req.params;
      const { status } = req?.body;

      if (!["paused", "active"].includes(status)) {
        return res.status(400).send({ error: "Invalid status" });
      }

      try {
        await donationCamp.updateOne(
          { _id: new ObjectId(id) },
          { $set: { status } }
        );
        res.send({ success: true });
      } catch (error) {
        res.status(500).send({ error: "Failed to update status" });
      }
    });

    // get single donation dettils api
    app.get("/donation-campaigns/:id", async (req, res) => {
      const { id } = req.params;

      try {
        const campaign = await donationCamp.findOne({ _id: new ObjectId(id) });

        if (!campaign)
          return res.status(404).send({ error: "Campaign not found" });

        res.json(campaign);
      } catch (error) {
        res.status(500).send({ error: "Failed to fetch campaign" });
      }
    });

    // Update the donation campnain
    app.patch("/donation-campaigns/:id", async (req, res) => {
      const { id } = req.params;
      const updateData = req.body;

      try {
        const result = await donationCamp.updateOne(
          { _id: new ObjectId(id) },
          { $set: updateData }
        );

        res.send({ success: true });
      } catch (error) {
        res.status(500).send({ error: "Failed to update campaign" });
      }
    });

    // get donators details
    app.get("/donation-campaigns/:id/donators", async (req, res) => {
      const { id } = req.params;

      try {
        const objectId = new ObjectId(id);

        const result = await donationCamp
          .aggregate([
            { $match: { _id: objectId } },
            { $unwind: "$donators" },
            {
              $lookup: {
                from: "users",
                localField: "donators.email",
                foreignField: "email",
                as: "userInfo",
              },
            },
            {
              $project: {
                _id: 0,
                email: "$donators.donorEmail",
                amount: "$donators.amount",
                name: { $arrayElemAt: ["$userInfo.name", 0] },
                image: { $arrayElemAt: ["$userInfo.image", 0] },
              },
            },
          ])
          .toArray();

        res.send({ donators: result });
      } catch (error) {
        res.status(500).send({ error: "Failed to fetch donators" });
      }
    });

    // ========================================== Payment =======================================
    // payment intent
    app.post("/create-payment-intent", async (req, res) => {
      const { amountInSents } = req?.body;
      try {
        const paymentIntent = await stripe.paymentIntents.create({
          amount: amountInSents,
          currency: "usd",
          payment_method_types: ["card"],
        });
        res.send({ clientSecret: paymentIntent.client_secret });
      } catch (error) {
        res.status(500).send({ error: error.message });
      }
    });

    // update the donated details

    // PATCH /donations/:id/donate
    app.patch("/donations/:id/donate", async (req, res) => {
      const donationId = req.params.id;
      const { donorEmail, donatedAmount } = req.body;

      if (!donorEmail || !donatedAmount) {
        return res
          .status(400)
          .json({ message: "Missing donorEmail or donatedAmount" });
      }

      try {
        const result = await donationCamp.updateOne(
          { _id: new ObjectId(donationId) },
          {
            $push: { donators: { donorEmail, amount: donatedAmount } },
            $inc: { totalDonatedAmount: parseFloat(donatedAmount) },
          }
        );

        if (result.modifiedCount === 1) {
          return res.send({ success: true });
        } else {
          return res
            .status(404)
            .send({ message: "Donation campaign not found" });
        }
      } catch (error) {
        console.error("Donation update error:", error);
        return res.status(500).send({ message: "Internal Server Error" });
      }
    });

    await client.connect();
    await client.db("admin").command({ ping: 1 });
    console.log(
      "Pinged your deployment. You successfully connected to MongoDB!"
    );
  } finally {
    // await client.close();
  }
}
run().catch(console.dir);

app.get("/", (req, res) => {
  res.send("Hello World!");
});

app.listen(port, () => {
  console.log(`Example app listening on port ${port}`);
});
