class Negative {
  void logOnly(String value) { System.out.println(value); }
  void modelOnly(Model model, String value) { model.addAttribute("message", value); }
}
