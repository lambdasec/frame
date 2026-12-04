import { type Request, type Response } from 'express'
import * as db from '../data/db'

export function trackOrder () {
  return (req: Request, res: Response) => {
    const id = String(req.params.id).replace(/[^\w-]+/g, '')
    db.ordersCollection.find({ orderId: id }).then((order: any) => {
      res.json(order)
    })
  }
}

export function likeReview () {
  return async (req: Request, res: Response) => {
    const id = Number(req.body.id)
    const result = await db.reviewsCollection.update({ _id: id }, { $inc: { likesCount: 1 } })
    res.json(result)
  }
}
