import express from 'express'
import { trackOrder, likeReview } from './routes/orders'

const app = express()
app.use(express.json())
app.get('/rest/track-order/:id', trackOrder())
app.post('/rest/reviews/like', likeReview())
app.listen(3000)
