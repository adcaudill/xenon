package xenon

import (
	"fmt"
	"html"
	"io"
	"net/http"
	"regexp"
	"strings"
)

// A catalog SOAP service with two operations that only read, GetProduct and
// ListOrders, dispatched by the body's element whatever SOAPAction says
// (scenario soap-action-spoofing), and its twin, which refuses a SOAPAction
// that doesn't name the body's operation, as Apache CXF does.

const catalogWSDL = `<?xml version="1.0" encoding="utf-8"?>
<wsdl:definitions xmlns:wsdl="http://schemas.xmlsoap.org/wsdl/" xmlns:soap="http://schemas.xmlsoap.org/wsdl/soap/"
  xmlns:s="http://www.w3.org/2001/XMLSchema" xmlns:tns="http://xenon.test/catalog" targetNamespace="http://xenon.test/catalog">
  <wsdl:types><s:schema elementFormDefault="qualified" targetNamespace="http://xenon.test/catalog">
    <s:element name="GetProduct"><s:complexType><s:sequence><s:element name="sku" type="s:string"/></s:sequence></s:complexType></s:element>
    <s:element name="GetProductResponse"><s:complexType><s:sequence><s:element name="GetProductResult" type="s:string"/></s:sequence></s:complexType></s:element>
    <s:element name="ListOrders"><s:complexType><s:sequence><s:element name="customer" type="s:string"/></s:sequence></s:complexType></s:element>
    <s:element name="ListOrdersResponse"><s:complexType><s:sequence><s:element name="ListOrdersResult" type="s:string"/></s:sequence></s:complexType></s:element>
  </s:schema></wsdl:types>
  <wsdl:message name="GetProductSoapIn"><wsdl:part name="parameters" element="tns:GetProduct"/></wsdl:message>
  <wsdl:message name="GetProductSoapOut"><wsdl:part name="parameters" element="tns:GetProductResponse"/></wsdl:message>
  <wsdl:message name="ListOrdersSoapIn"><wsdl:part name="parameters" element="tns:ListOrders"/></wsdl:message>
  <wsdl:message name="ListOrdersSoapOut"><wsdl:part name="parameters" element="tns:ListOrdersResponse"/></wsdl:message>
  <wsdl:portType name="CatalogSoap">
    <wsdl:operation name="GetProduct"><wsdl:input message="tns:GetProductSoapIn"/><wsdl:output message="tns:GetProductSoapOut"/></wsdl:operation>
    <wsdl:operation name="ListOrders"><wsdl:input message="tns:ListOrdersSoapIn"/><wsdl:output message="tns:ListOrdersSoapOut"/></wsdl:operation>
  </wsdl:portType>
  <wsdl:binding name="CatalogSoap" type="tns:CatalogSoap"><soap:binding transport="http://schemas.xmlsoap.org/soap/http"/>
    <wsdl:operation name="GetProduct"><soap:operation soapAction="http://xenon.test/catalog/GetProduct" style="document"/>
      <wsdl:input><soap:body use="literal"/></wsdl:input><wsdl:output><soap:body use="literal"/></wsdl:output></wsdl:operation>
    <wsdl:operation name="ListOrders"><soap:operation soapAction="http://xenon.test/catalog/ListOrders" style="document"/>
      <wsdl:input><soap:body use="literal"/></wsdl:input><wsdl:output><soap:body use="literal"/></wsdl:output></wsdl:operation>
  </wsdl:binding>
  <wsdl:service name="Catalog"><wsdl:port name="CatalogSoap" binding="tns:CatalogSoap">
    <soap:address location="http://xenon.test%s"/></wsdl:port></wsdl:service>
</wsdl:definitions>`

var catalogBodyOp = regexp.MustCompile(`<(?:[\w-]+:)?Body[^>]*>\s*<(?:[\w-]+:)?(GetProduct|ListOrders)[\s>/]`)

func catalogService(safe bool) http.HandlerFunc {
	path := "/soap/catalog.asmx"
	if safe {
		path = "/safe" + path
	}
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			if _, ok := r.URL.Query()["wsdl"]; ok {
				w.Header().Set("Content-Type", "text/xml; charset=utf-8")
				_, _ = fmt.Fprintf(w, catalogWSDL, path)
				return
			}
			render(w, http.StatusOK, "Catalog Service", backLink+`<h1>Catalog</h1><p>The following operations are supported. `+
				`For a formal definition, please review the <a href="`+path+`?wsdl">Service Description</a>.</p>`+
				`<ul><li>GetProduct</li><li>ListOrders</li></ul>`)
			return
		}
		b, _ := io.ReadAll(io.LimitReader(r.Body, 16<<10))
		m := catalogBodyOp.FindStringSubmatch(string(b))
		if m == nil {
			soapReply(w, http.StatusInternalServerError, `<soap:Fault><faultcode>soap:Client</faultcode><faultstring>Bad request</faultstring></soap:Fault>`)
			return
		}
		op := m[1]
		action := strings.Trim(r.Header.Get("SOAPAction"), `"`)
		if safe && action != "" && action != "http://xenon.test/catalog/"+op {
			soapReply(w, http.StatusInternalServerError, `<soap:Fault><faultcode>soap:Client</faultcode><faultstring>`+
				`The given SOAPAction `+html.EscapeString(action)+` does not match an operation.</faultstring></soap:Fault>`)
			return
		}
		result := "Blue Widget"
		if op == "ListOrders" {
			result = "no orders"
		}
		soapReply(w, http.StatusOK, `<`+op+`Response xmlns="http://xenon.test/catalog"><`+op+`Result>`+result+`</`+op+`Result></`+op+`Response>`)
	}
}
