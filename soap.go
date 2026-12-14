package xenon

import (
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// An ASMX-style SOAP service (scenario soap-sqli): /soap/inventory.asmx
// shows a help page, answers ?wsdl with its WSDL, and handles GetItem,
// whose id is quoted into a (simulated) MySQL query: a quote produces a
// SOAP fault with MySQL's syntax error. The safe twin binds the id. Only
// the id element's text is read; nothing in the envelope is resolved or
// executed.

const inventoryWSDL = `<?xml version="1.0" encoding="utf-8"?>
<wsdl:definitions xmlns:wsdl="http://schemas.xmlsoap.org/wsdl/" xmlns:soap="http://schemas.xmlsoap.org/wsdl/soap/"
  xmlns:s="http://www.w3.org/2001/XMLSchema" xmlns:tns="http://xenon.test/inventory" targetNamespace="http://xenon.test/inventory">
  <wsdl:types>
    <s:schema elementFormDefault="qualified" targetNamespace="http://xenon.test/inventory">
      <s:element name="GetItem"><s:complexType><s:sequence><s:element name="id" type="s:string"/></s:sequence></s:complexType></s:element>
      <s:element name="GetItemResponse"><s:complexType><s:sequence><s:element name="GetItemResult" type="s:string"/></s:sequence></s:complexType></s:element>
    </s:schema>
  </wsdl:types>
  <wsdl:message name="GetItemSoapIn"><wsdl:part name="parameters" element="tns:GetItem"/></wsdl:message>
  <wsdl:message name="GetItemSoapOut"><wsdl:part name="parameters" element="tns:GetItemResponse"/></wsdl:message>
  <wsdl:portType name="InventorySoap"><wsdl:operation name="GetItem">
    <wsdl:input message="tns:GetItemSoapIn"/><wsdl:output message="tns:GetItemSoapOut"/></wsdl:operation></wsdl:portType>
  <wsdl:binding name="InventorySoap" type="tns:InventorySoap">
    <soap:binding transport="http://schemas.xmlsoap.org/soap/http"/>
    <wsdl:operation name="GetItem"><soap:operation soapAction="http://xenon.test/inventory/GetItem" style="document"/>
      <wsdl:input><soap:body use="literal"/></wsdl:input><wsdl:output><soap:body use="literal"/></wsdl:output></wsdl:operation>
  </wsdl:binding>
  <wsdl:service name="Inventory"><wsdl:port name="InventorySoap" binding="tns:InventorySoap">
    <soap:address location="http://inventory.internal%s"/></wsdl:port></wsdl:service>
</wsdl:definitions>`

// soapID returns the text of the envelope's id element.
func soapID(body io.Reader) (string, bool) {
	d := xml.NewDecoder(io.LimitReader(body, 1<<16))
	inID := false
	for {
		tok, err := d.Token()
		if err != nil {
			return "", false
		}
		switch t := tok.(type) {
		case xml.StartElement:
			inID = t.Name.Local == "id"
		case xml.CharData:
			if inID {
				return string(t), true
			}
		case xml.EndElement:
			inID = false
		}
	}
}

func soapReply(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "text/xml; charset=utf-8")
	w.WriteHeader(status)
	_, _ = fmt.Fprintf(w, `<?xml version="1.0" encoding="utf-8"?><soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/">`+
		`<soap:Body>%s</soap:Body></soap:Envelope>`, body)
}

func inventoryService(safe bool) http.HandlerFunc {
	path := "/soap/inventory.asmx"
	if safe {
		path = "/safe" + path
	}
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			if _, ok := r.URL.Query()["wsdl"]; ok {
				w.Header().Set("Content-Type", "text/xml; charset=utf-8")
				_, _ = fmt.Fprintf(w, inventoryWSDL, path)
				return
			}
			render(w, http.StatusOK, "Inventory Service", backLink+`<h1>Inventory</h1><p>The following operations are supported. `+
				`For a formal definition, please review the <a href="`+path+`?wsdl">Service Description</a>.</p><ul><li>GetItem</li></ul>`)
			return
		}
		id, ok := soapID(r.Body)
		if !ok {
			soapReply(w, http.StatusInternalServerError, `<soap:Fault><faultcode>soap:Client</faultcode><faultstring>Bad request</faultstring></soap:Fault>`)
			return
		}
		if !safe && strings.Count(id, "'")%2 == 1 {
			soapReply(w, http.StatusInternalServerError, `<soap:Fault><faultcode>soap:Server</faultcode><faultstring>`+
				`MySql.Data.MySqlClient.MySqlException: You have an error in your SQL syntax; check the manual that corresponds `+
				`to your MySQL server version for the right syntax to use near ''' at line 1</faultstring></soap:Fault>`)
			return
		}
		name := "none"
		if strings.TrimSpace(id) == "1" {
			name = "Blue Widget"
		}
		soapReply(w, http.StatusOK, `<GetItemResponse xmlns="http://xenon.test/inventory"><GetItemResult>`+name+`</GetItemResult></GetItemResponse>`)
	}
}

func soapRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/soap/inventory.asmx", inventoryService(false))
	mux.HandleFunc("/safe/soap/inventory.asmx", inventoryService(true))
	mux.HandleFunc("/soap/catalog.asmx", catalogService(false))
	mux.HandleFunc("/safe/soap/catalog.asmx", catalogService(true))
}
