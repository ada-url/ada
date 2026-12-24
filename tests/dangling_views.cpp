// Compiled with `-fsyntax-only -Xclang -verify`: Clang must report exactly the
// warnings that the comments below expect.
#include "ada.h"

void views_into_a_temporary() {
  // expected-warning@+1 {{destroyed at the end of the full-expression}}
  std::string_view href = ada::parse("http://a/b")->get_href();
  // expected-warning@+1 {{destroyed at the end of the full-expression}}
  std::string_view host = ada::parse("http://a/b").value().get_host();
  // expected-warning@+1 {{destroyed at the end of the full-expression}}
  std::string_view path = ada::parse<ada::url>("http://a/b")->get_pathname();
  // expected-warning@+1 {{destroyed at the end of the full-expression}}
  const auto& components = ada::parse("http://a/b")->get_components();
  // expected-warning@+1 {{destroyed at the end of the full-expression}}
  auto value = ada::url_search_params("a=1").get("a");
  // expected-warning@+1 {{destroyed at the end of the full-expression}}
  auto keys = ada::url_search_params("a=1").get_keys();
}

void views_into_a_live_object() {
  auto url = ada::parse("http://a/b?a=1");
  std::string_view href = url->get_href();
  std::string copy(ada::parse("http://a/b")->get_href());
  ada::url_search_params params(url->get_search());
  auto value = params.get("a");
  auto keys = params.get_keys();
  for (const auto& [key, val] : ada::url_search_params("a=1")) {
    copy += key + val;
  }
}
