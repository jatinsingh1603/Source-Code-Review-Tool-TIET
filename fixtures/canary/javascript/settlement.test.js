const app = require("./settlement");

const customer = {
  mobile: "{{pii:indian_mobile:1}}",
  card: "{{pii:credit_card:1}}",
  gstin: "{{pii:gstin}}",
  ifsc: "{{pii:ifsc_code}}",
};

test("payout", () => {
  expect(app).toBeDefined();
  expect(customer.card).toContain(" ");
});
