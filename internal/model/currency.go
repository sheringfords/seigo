package model

import (
	"errors"
	"fmt"
	"strings"
)

// The codes of ISO 4217 for money in circulation. Codes of funds, metals and tests
// are left out: nobody pays with them.
const currencies = ` AED AFN ALL AMD AOA ARS AUD AWG AZN BAM BBD BDT BHD BIF BMD BND BOB BRL BSD BTN BWP BYN BZD
 CAD CDF CHF CLP CNY COP CRC CUP CVE CZK DJF DKK DOP DZD EGP ERN ETB EUR FJD FKP GBP GEL GHS GIP GMD GNF GTQ GYD
 HKD HNL HTG HUF IDR ILS INR IQD IRR ISK JMD JOD JPY KES KGS KHR KMF KPW KRW KWD KYD KZT LAK LBP LKR LRD LSL LYD
 MAD MDL MGA MKD MMK MNT MOP MRU MUR MVR MWK MXN MYR MZN NAD NGN NIO NOK NPR NZD OMR PAB PEN PGK PHP PKR PLN PYG
 QAR RON RSD RUB RWF SAR SBD SCR SDG SEK SGD SHP SLE SOS SRD SSP STN SVC SYP SZL THB TJS TMT TND TOP TRY TTD TWD TZS
 UAH UGX USD UYU UZS VED VES VND VUV WST XAF XCD XCG XOF XPF YER ZAR ZMW ZWG `

// ErrCurrency means that a text is no currency code of ISO 4217.
var ErrCurrency = errors.New("not an ISO 4217 currency code")

// ParseCurrency returns the code in capitals. Some APIs, such as Stripe, write it in
// small letters.
func ParseCurrency(s string) (string, error) {
	code := strings.ToUpper(s)
	if len(s) != 3 || strings.Trim(code, "ABCDEFGHIJKLMNOPQRSTUVWXYZ") != "" || !strings.Contains(strings.ReplaceAll(currencies, "\n", " "), " "+code+" ") {
		return "", fmt.Errorf("%w: %.80q", ErrCurrency, s)
	}
	return code, nil
}
