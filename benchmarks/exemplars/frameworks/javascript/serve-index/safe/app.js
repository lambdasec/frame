const express = require('express')

const app = express()
// files are served by name only; nothing lists the directory
app.use('/ftp', express.static('ftp', { index: false }))
app.listen(3000)
