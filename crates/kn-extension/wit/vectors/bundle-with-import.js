import { helper } from './helper.js'

export function beforeSave(write) {
  return helper(write)
}
