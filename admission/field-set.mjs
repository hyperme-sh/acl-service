export function hasExactFields(value, fields) {
  return Object.keys(value).length === fields.length &&
    fields.every(field => Object.prototype.propertyIsEnumerable.call(value, field));
}
