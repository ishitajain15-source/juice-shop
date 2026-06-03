/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import chai from 'chai'
import sinon from 'sinon'
import sinonChai from 'sinon-chai'
import * as models from '../../models/index'
import { BasketModel } from '../../models/basket'
import { login } from '../../routes/login'

const expect = chai.expect
chai.use(sinonChai)

const tick = async () => { await new Promise((resolve) => setImmediate(resolve)) }

// Security audit regression tests: SQL Injection authentication bypass (OWASP A03:2021 - Injection)
describe('securityAudit: SQL Injection in login', () => {
  let req: any
  let res: any
  let next: any
  let queryStub: sinon.SinonStub

  beforeEach(() => {
    req = { body: {} }
    res = { json: sinon.spy(), status: sinon.stub().returnsThis(), send: sinon.spy() }
    next = sinon.spy()
    queryStub = sinon.stub(models.sequelize, 'query')
  })

  afterEach(() => {
    sinon.restore()
  })

  it('passes the email as a bound parameter instead of concatenating it into the SQL string', async () => {
    queryStub.resolves(null)
    req.body = { email: "' OR 1=1--", password: 'anything' }

    login()(req, res, next)
    await tick()

    expect(queryStub.calledOnce).to.equal(true)
    const [sql, options] = queryStub.firstCall.args
    expect(sql).to.not.contain('OR 1=1')
    expect(sql).to.not.contain("'")
    expect(options.bind.email).to.equal("' OR 1=1--")
  })

  it('rejects the classic " OR 1=1-- bypass with HTTP 401 instead of returning a user', async () => {
    queryStub.resolves(null) // a parameterized query treats the payload as a literal email -> no match
    req.body = { email: "' OR 1=1--", password: 'anything' }

    login()(req, res, next)
    await tick()

    expect(res.status).to.have.been.calledWith(401)
    expect(res.json.called).to.equal(false)
  })

  it('uses an identical, constant query string regardless of attacker-controlled input', async () => {
    queryStub.resolves(null)

    login()({ body: { email: "admin@juice-sh.op'--", password: 'x' } } as any, res, next)
    await tick()
    login()({ body: { email: "' UNION SELECT * FROM Users--", password: 'y' } } as any, res, next)
    await tick()

    const firstSql = queryStub.firstCall.args[0]
    const secondSql = queryStub.secondCall.args[0]
    expect(firstSql).to.equal(secondSql)
  })

  it('still authenticates a legitimate user whose credentials match the bound parameters', async () => {
    queryStub.resolves({ id: 1, email: 'jim@juice-sh.op', totpSecret: '' })
    sinon.stub(BasketModel, 'findOrCreate').resolves([{ id: 42 } as BasketModel, false])
    req.body = { email: 'jim@juice-sh.op', password: 'ncc-1701' }

    login()(req, res, next)
    await tick()
    await tick()

    expect(res.json.calledOnce).to.equal(true)
    const payload = res.json.firstCall.args[0]
    expect(payload.authentication.umail).to.equal('jim@juice-sh.op')
    expect(payload.authentication.bid).to.equal(42)
    expect(typeof payload.authentication.token).to.equal('string')
  })
})
