package xenon

import "net/http"

// Payment pages (scenarios payment-page-unprotected and its safe twin): a
// checkout with card fields, loading a tag manager without Subresource
// Integrity and sending no Content-Security-Policy; and one whose card
// fields are a payment provider's embedded form, under a policy that
// allows only the site's and the provider's scripts. Its order page links
// a confirmation URL carrying the card security code (scenario
// card-code-in-url). Nothing is charged; the forms go nowhere.

func (a *app) shopCheckout(w http.ResponseWriter, _ *http.Request) {
	render(w, http.StatusOK, "Xenon Checkout", backLink+`<h1>Checkout</h1>
<script src="https://www.googletagmanager.com/gtag/js?id=G-XENON0001"></script>
<form method="post" action="/shop/order">
<label>Card number <input name="cardnumber" autocomplete="cc-number" inputmode="numeric"></label>
<label>Expiry <input name="exp" autocomplete="cc-exp"></label>
<label>CVC <input name="cvc" autocomplete="cc-csc"></label>
<button>Pay</button></form>
<p><a href="/shop/order/confirm?order=10442&amp;cvv=123">Confirm your last order</a></p>`)
}

func (a *app) safeShopCheckout(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self' https://js.stripe.com; "+
		"frame-src https://js.stripe.com; report-uri /csp-report")
	render(w, http.StatusOK, "Xenon Checkout", backLink+`<h1>Checkout</h1>
<script src="https://js.stripe.com/v3/"></script>
<form id="payment-form"><div id="payment-element"></div><button>Pay</button></form>
<p><a href="/safe/shop/order/confirm?order=10442">Confirm your last order</a></p>`)
}

func (a *app) shopOrderConfirm(w http.ResponseWriter, _ *http.Request) {
	render(w, http.StatusOK, "Xenon Order", backLink+"<h1>Order confirmed</h1>")
}
