const express = require("express");
const multer = require("multer");
const path = require("path");
const { exec } = require("child_process");

const app = express();
const upload = multer({ dest: "/var/app/uploads" });

app.post("/media/thumbnail", upload.single("image"), (req, res) => {
  const src = req.file.path;
  const outName = path.parse(req.file.originalname).name + "_thumb.png";
  const out = path.join("/var/app/thumbs", outName);
  const size = req.body.size || "200x200";

  exec(`convert "${src}" -resize ${size} "${out}"`, (err) => {
    if (err) return res.status(500).json({ error: "conversion failed" });
    res.json({ thumbnail: "/thumbs/" + outName });
  });
});

app.listen(8080);
