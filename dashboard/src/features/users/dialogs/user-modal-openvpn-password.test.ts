import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import ts from 'typescript'

// The user dialog is a 2,500-line react-hook-form component; what decides the OpenVPN password's look is which
// input control its FormField renders. That is read off the source the way the locale scan reads t() calls.
const SOURCE = readFileSync(new URL('./user-modal.tsx', import.meta.url), 'utf8')
const tree = ts.createSourceFile('user-modal.tsx', SOURCE, ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX)

/** The JSX elements named `component` rendered anywhere inside the FormField whose `name` is `fieldName`. */
const componentsInside = (fieldName: string, component: string): number => {
  let count = 0
  const countIn = (root: ts.Node) => {
    const visit = (child: ts.Node) => {
      if (ts.isJsxSelfClosingElement(child) || ts.isJsxOpeningElement(child)) {
        if (child.tagName.getText(tree) === component) count += 1
      }
      ts.forEachChild(child, visit)
    }
    ts.forEachChild(root, visit)
  }
  // Walk the whole file once; a field that was matched is not walked again from outside.
  const walk = (node: ts.Node): boolean => {
    let matched = false
    if (ts.isJsxSelfClosingElement(node) || ts.isJsxOpeningElement(node)) {
      const tag = node.tagName.getText(tree)
      const nameAttribute = node.attributes.properties.find(
        attribute => ts.isJsxAttribute(attribute) && attribute.name.getText(tree) === 'name',
      )
      const name = nameAttribute && ts.isJsxAttribute(nameAttribute) ? (nameAttribute.initializer as ts.StringLiteral | undefined)?.text : undefined
      matched = tag === 'FormField' && name === fieldName
      // A FormField with JSX children wraps them (count from the JsxElement); a self-closing one holds only its props.
      if (matched) countIn(ts.isJsxOpeningElement(node) ? node.parent : node)
    }
    if (matched) return false
    ts.forEachChild(node, walk)
    return false
  }
  walk(tree)
  return count
}

test('the OpenVPN password is a plain input: visible, with no show/hide (eye) toggle', () => {
  assert.equal(componentsInside('proxy_settings.openvpn.password', 'Input'), 1)
  assert.equal(componentsInside('proxy_settings.openvpn.password', 'PasswordInput'), 0)
})

test('the MTProto secret, which the OpenVPN password is shown like, is unchanged', () => {
  assert.equal(componentsInside('proxy_settings.mtproto.secret', 'Input'), 1)
  assert.equal(componentsInside('proxy_settings.mtproto.secret', 'PasswordInput'), 0)
})

test('both keep their regenerate button, and nothing more', () => {
  assert.equal(componentsInside('proxy_settings.openvpn.password', 'Button'), 1)
  assert.equal(componentsInside('proxy_settings.mtproto.secret', 'Button'), 1)
})
