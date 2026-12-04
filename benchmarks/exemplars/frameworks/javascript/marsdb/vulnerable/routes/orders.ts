import { type Request, type Response } from 'express'
import * as db from '../data/db'

export function trackOrder () {
  return (req: Request, res: Response) => {
    const id = req.params.id
    db.ordersCollection.find({ $where: `this.orderId === '${id}'` }).then((order: any) => { // frame-expect: CWE-94 ($where runs as JavaScript)
      res.json(order)
    })
  }
}

export function likeReview () {
  return async (req: Request, res: Response) => {
    // `{ "id": { "$ne": -1 } }` in the body selects every review
    const result = await db.reviewsCollection.update({ _id: req.body.id }, { $inc: { likesCount: 1 } }, { multi: true }) // frame-expect: CWE-943
    res.json(result)
  }
}
