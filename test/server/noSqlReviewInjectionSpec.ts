/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import chai from 'chai'
import sinon from 'sinon'
import sinonChai from 'sinon-chai'
import * as db from '../../data/mongodb'
import { updateProductReviews } from '../../routes/updateProductReviews'

const expect = chai.expect
chai.use(sinonChai)

const tick = async () => { await new Promise((resolve) => setImmediate(resolve)) }

// Security audit regression tests: NoSQL Injection in review update (OWASP A03:2021 - Injection)
describe('securityAudit: NoSQL Injection in product review update', () => {
  let req: any
  let res: any
  let next: any
  let updateStub: sinon.SinonStub

  beforeEach(() => {
    req = { body: {}, headers: {} }
    res = { json: sinon.spy(), status: sinon.stub().returnsThis(), send: sinon.spy() }
    next = sinon.spy()
    updateStub = sinon.stub(db.reviewsCollection, 'update').resolves({ modified: 1, original: [] })
  })

  afterEach(() => {
    sinon.restore()
  })

  it('rejects a non-string id (e.g. a {$ne} selector) with HTTP 400 and never reaches the database', async () => {
    req.body = { id: { $ne: -1 }, message: 'pwned' }

    updateProductReviews()(req, res, next)
    await tick()

    expect(res.status).to.have.been.calledWith(400)
    expect(updateStub.called).to.equal(false)
  })

  it('rejects an array id used to smuggle an operator with HTTP 400', async () => {
    req.body = { id: [{ $gt: '' }], message: 'pwned' }

    updateProductReviews()(req, res, next)
    await tick()

    expect(res.status).to.have.been.calledWith(400)
    expect(updateStub.called).to.equal(false)
  })

  it('updates only the single targeted review for a valid string id and never enables multi-update', async () => {
    req.body = { id: 'a-real-review-id', message: 'legitimate edit' }

    updateProductReviews()(req, res, next)
    await tick()

    expect(updateStub.calledOnce).to.equal(true)
    const args = updateStub.firstCall.args
    expect(args[0]).to.deep.equal({ _id: 'a-real-review-id' })
    const options = args[2]
    expect(options === undefined || options.multi !== true).to.equal(true)
  })
})
