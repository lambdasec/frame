const express = require('express')
const serveIndex = require('serve-index')

const app = express()
app.use('/ftp', serveIndex('ftp', { icons: true })) // frame-expect: CWE-548
app.use('/ftp', express.static('ftp'))
app.listen(3000)
