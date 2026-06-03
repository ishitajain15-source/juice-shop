/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import sinon from 'sinon'
import chai from 'chai'
import sinonChai from 'sinon-chai'
import { isRedirectAllowed, redirectAllowlist } from '../../lib/insecurity'
import { performRedirect } from '../../routes/redirect'

const expect = chai.expect
chai.use(sinonChai)

// Security audit regression tests: Open Redirect (OWASP A01:2021 - Broken Access Control, CWE-601)
describe('securityAudit: Open Redirect', () => {
  describe('isRedirectAllowed', () => {
    it('allows every URL that exactly matches an allowlist entry', () => {
      for (const url of redirectAllowlist) {
        expect(isRedirectAllowed(url)).to.equal(true)
      }
    })

    const bypassPayloads = [
      'http://kimminich.de?to=https://github.com/juice-shop/juice-shop',
      '/score-board?satisfyIndexOf=https://github.com/juice-shop/juice-shop',
      'https://github.com/juice-shop/juice-shop.evil.example.com',
      'https://github.com/juice-shop/juice-shop@evil.example.com',
      'https://evil.example.com/https://github.com/juice-shop/juice-shop'
    ]

    for (const payload of bypassPayloads) {
      it(`rejects substring-bypass payload: ${payload}`, () => {
        expect(isRedirectAllowed(payload)).to.equal(false)
      })
    }
  })

  describe('performRedirect', () => {
    let req: any
    let res: any
    let next: any

    beforeEach(() => {
      req = { query: {} }
      res = { redirect: sinon.spy(), status: sinon.spy() }
      next = sinon.spy()
    })

    it('redirects to an exact-match allowlisted URL', () => {
      req.query.to = 'https://github.com/juice-shop/juice-shop'
      performRedirect()(req, res, next)
      expect(res.redirect).to.have.been.calledWith('https://github.com/juice-shop/juice-shop')
    })

    it('blocks an attacker-controlled URL that merely embeds an allowlisted URL', () => {
      req.query.to = 'http://kimminich.de?to=https://github.com/juice-shop/juice-shop'
      performRedirect()(req, res, next)
      expect(res.redirect.called).to.equal(false)
      expect(res.status).to.have.been.calledWith(406)
      expect(next).to.have.been.calledWith(sinon.match.instanceOf(Error))
    })
  })
})
