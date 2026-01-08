//
//  file-tree-provider.ts
//  Tweak Studio
//
//  Created by Tanner Bennett on 2022-10-16
//  Copyright © 2025 Tanner Bennett. All rights reserved.
//

import BaseProvider from './base-provider';
import assert from 'assert';
import { TreeItem, Uri } from 'vscode';

export interface ProjectNode extends TreeItem {
    label: string;
    resourceUri: Uri
    children?: ProjectNode[];
}

// type FileTree = { [key: string]: ProjectNode }
type UriComponents = { uri: Uri, parts: string[] }

type FsNode = {
    label: string;
    resourceUri: Uri;
    children?: { [key: string]: FsNode };
}

class FileTree {
    private storage = {};

    // static get new(): FileTree {
    //     const tree = new FileTree();
    //     const proxy = new Proxy(tree, tree);
    //     return proxy as FileTree;
    // }

    private projectNodeFrom(node: FsNode): ProjectNode;
    private projectNodeFrom(node: undefined): undefined;
    private projectNodeFrom(node: FsNode | undefined): ProjectNode | undefined;
    private projectNodeFrom(node: FsNode | undefined): ProjectNode | undefined {
        if (!node) return undefined;

        const children = !node.children ? undefined : Object.values(node.children).map(
            n => this.projectNodeFrom(n)
        );
        return { ...node, children: children };
    }

    addFile(file: UriComponents) {

    }

    private getOrAddNode(path: string) {//: FsNode {
    }

    private getNode(path: string): FsNode | undefined {
        const components = path.split('/');
        let parent = this.storage;
        let node: FsNode | undefined = undefined;

        for (const pathComponent of components) {
            // @ts-ignore
            node = parent[pathComponent];
            if (!node) {
                return undefined;
            }

            parent = node;
        }

        return node;
    }
}

/** WIP; intended to display an actual tree structure with files nested in folders */
export abstract class FileTreeViewProvider extends BaseProvider<ProjectNode> {
    protected files: TreeItem[] = [];
    protected tree: ProjectNode[] = [];

    private buildTree() {
        const filesPathComponents: UriComponents[] = this.files.map(f => {
            const components = f.resourceUri!.path.split('/');
            components.shift(); // Remove leading '' element
            return { uri: f.resourceUri!, parts: components };
        });

        const roots = this.treeNodesAtDepth(0, filesPathComponents);
        this.tree = this.consolidateNodes(roots);
    }

    private buildTreeFromFiles(files: UriComponents[]): ProjectNode[] {
        // const tree = FileTree.new;
        const tree = new FileTree();

        for (const file of files) {
            let pathNode = {};
            for (const pathComponent of file.parts) {
                // @ts-ignore
                pathNode = tree[pathComponent];
                if (!pathNode) {
                    // @ts-ignore
                    tree[pathComponent] = {};
                }
            }
        }

        return [];
    }

    private treeNodesAtDepth(depth: number, pathComponents: UriComponents[], parent?: string): ProjectNode[] {
        assert(parent ? depth > 0 : true);

        return pathComponents
            .filter(components => components.parts.length > depth)
            .filter(components => parent ? components.parts[depth-1] === parent : true)
            .map((components): ProjectNode => {
                // Node name is the current path component
                const nodeName = components.parts[depth];
                // We're a leaf node if we're at the end of components.parts
                const isLeaf = depth === (components.parts.length - 1);

                // New URI is computed from the old URI based on how deep we are
                const uriDepth = components.parts.length;
                const parentOffset = uriDepth - (depth + 1);
                const uriRelativePath = '/..'.repeat(parentOffset);

                // We only have children if we're not at the end of the components
                const childNodes = isLeaf ? undefined : this.treeNodesAtDepth(depth+1, pathComponents, nodeName);

                return {
                    label: nodeName ?? 'nil',
                    children: childNodes,
                    resourceUri: Uri.joinPath(components.uri, uriRelativePath),
                };
            });
    }

    private consolidateNodes(nodes: undefined): undefined;
    private consolidateNodes(nodes: ProjectNode[]): ProjectNode[];
    private consolidateNodes(nodes: ProjectNode[] | undefined): ProjectNode[] | undefined;
    private consolidateNodes(nodes: ProjectNode[] | undefined): ProjectNode[] | undefined {
        if (!nodes) return undefined;

        const flattened: FileTree = new FileTree();

        // For each node...
        for (const node of nodes) {
            // Grab the matching node in our tree
            // @ts-ignore
            let targetNode = flattened[node.label];
            if (targetNode) {
                // And merge them
                // @ts-ignore
                flattened[node.label] = this.mergeNodes(node, targetNode);
            } else {
                // Or insert the current node into the tree
                // @ts-ignore
                flattened[node.label] = node;
                targetNode = node;
            }

            // Recurse into the node's children
            targetNode.children = this.consolidateNodes(targetNode.children);
        }

        // Pull the nodes out of the tree
        const sorted = Object.values(flattened).sort((a, b) => {
            return a.label.localeCompare(b.label);
        });
        return sorted;
    }

    private mergeNodes(node1: ProjectNode, node2: ProjectNode): ProjectNode {
        assert(node1.label === node2.label);
        assert((node1.children === undefined) === (node2.children === undefined));

        const isLeaf = node1.children === undefined;
        const newChildren = isLeaf ? undefined : node1.children!.concat(node2.children!);

        return {
            label: node1.label,
            children: this.uniqueChildren(newChildren),
            resourceUri: node1.resourceUri,
        };
    }

    private uniqueChildren(nodes: undefined): undefined;
    private uniqueChildren(nodes: ProjectNode[]): ProjectNode[];
    private uniqueChildren(nodes: ProjectNode[] | undefined): ProjectNode[] | undefined;
    private uniqueChildren(nodes: ProjectNode[] | undefined): ProjectNode[] | undefined {
        if (!nodes) return undefined;

        const paths: Set<string> = new Set()
        const uniqued: ProjectNode[] = []

        for (const node of nodes) {
            // Skip existing
            if (paths.has(node.resourceUri.path)) {
                continue;
            }

            paths.add(node.resourceUri.path);
            uniqued.push(node);
        }

        return uniqued;
    }

    async getChildren(element?: ProjectNode): Promise<ProjectNode[]> {
        // Case: initial load of all files
        if (!element) {
            let resultsOrPromise = this.reloadData();

            // Only show status if reloadData gave us a promise
            if (!Array.isArray(resultsOrPromise)) {
                this.showStatus();
                resultsOrPromise = resultsOrPromise.finally(this.clearStatus);
                this.files = await resultsOrPromise;
            }
            else {
                this.files = resultsOrPromise;
            }

            // Build file tree
            this.buildTree();

            // Return top-level directories
            return this.tree;
        }
        // Case: get children of specific node
        else {
            return element.children ?? [];
        }
    }
}
